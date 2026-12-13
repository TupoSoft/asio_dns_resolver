#include "udp_dns_transport.hpp"
#include "datagram_socket.hpp"

#include <ranges>
#include <utility>

#include "boost/asio/experimental/awaitable_operators.hpp"
#include "boost/asio/experimental/channel.hpp"
#include "boost/random/random_device.hpp"
#include "boost/random/uniform_int_distribution.hpp"

namespace asio = boost::asio;
namespace dns = tuposoft::asio::dns;

using channel = asio::experimental::channel<void(boost::system::error_code, dns::dns_response)>;
using asio::experimental::awaitable_operators::operator||;

namespace {
    auto generate_query_id() -> std::uint16_t {
        thread_local auto generator = boost::random::random_device{};
        const auto distribution =
                boost::random::uniform_int_distribution<std::uint16_t>{0, std::numeric_limits<std::uint16_t>::max()};
        return distribution(generator);
    }

    class pending_dns_query {
        dns::dns_query query;
        channel reply_channel;

    public:
        pending_dns_query(const asio::any_io_executor &executor, dns::dns_query query) :
            query{std::move(query)}, reply_channel{executor, 1} {}

        auto get_query() -> dns::dns_query & { return query; }

        auto get_reply_channel() -> channel & { return reply_channel; }
    };

    class pending_registration {
        std::uint16_t query_id_;
        std::unordered_map<std::uint16_t, std::shared_ptr<pending_dns_query>> &entries_;

    public:
        pending_registration(const pending_registration &) = delete;
        pending_registration(pending_registration &&) = delete;

        auto operator=(const pending_registration &) -> pending_registration & = delete;
        auto operator=(pending_registration &&) -> pending_registration & = delete;

        pending_registration(decltype(entries_) entries, const std::shared_ptr<pending_dns_query> &pending_dns_query,
                             const std::function<std::uint16_t()> &generate_id = &generate_query_id) :
            query_id_(generate_id()), entries_(entries) {

            auto inserted = entries.try_emplace(query_id_, pending_dns_query).second;

            while (!inserted && entries_.size() < std::numeric_limits<std::uint16_t>::max() + 1) {
                ++query_id_;

                inserted = entries.try_emplace(query_id_, pending_dns_query).second;
            }

            if (!inserted) {
                throw std::runtime_error{"Query registration failed: all IDs are taken"};
            }

            auto &[header, question] = pending_dns_query->get_query();
            header.id = query_id_;
        }

        ~pending_registration() { entries_.erase(query_id_); }
    };

    class asio_datagram_socket final : public dns::datagram_socket {
    public:
        explicit asio_datagram_socket(const asio::any_io_executor &executor) : socket_{executor} {}

        auto get_executor() -> asio::any_io_executor override { return socket_.get_executor(); };

        auto connect(const asio::ip::udp::endpoint endpoint) -> asio::awaitable<void> override {
            co_await socket_.async_connect(endpoint, asio::use_awaitable);
        };

        auto send(const asio::const_buffer buf) -> asio::awaitable<void> override {
            co_await socket_.async_send(buf, asio::use_awaitable);
        };

        auto receive(const asio::mutable_buffer buf)
                -> asio::awaitable<std::pair<boost::system::error_code, std::size_t>> override {
            const auto [err, bytes] = co_await socket_.async_receive(buf, asio::as_tuple(asio::use_awaitable));
            co_return std::pair{err, bytes};
        };

        auto close() noexcept -> void override {
            auto ignored = boost::system::error_code{};
            socket_.shutdown(asio::socket_base::shutdown_both, ignored); // NOLINT(*-unused-return-value)
            socket_.close(ignored); // NOLINT(*-unused-return-value)
        };

    private:
        asio::ip::udp::socket socket_;
    };

    class udp_dns_transport final : public dns::dns_transport, public std::enable_shared_from_this<udp_dns_transport> {
    public:
        explicit udp_dns_transport(std::unique_ptr<dns::datagram_socket> socket) :
            socket_{std::move(socket)}, strand_{asio::make_strand(socket_->get_executor())} {}

        udp_dns_transport(const udp_dns_transport &) = delete;
        udp_dns_transport(udp_dns_transport &&) = delete;

        auto operator=(const udp_dns_transport &) = delete;
        auto operator=(udp_dns_transport &&) = delete;

        ~udp_dns_transport() override { socket_->close(); }

        auto connect(asio::ip::udp::endpoint remote) -> asio::awaitable<void> override {
            return asio::co_spawn(strand_, connect_on_strand(shared_from_this(), std::move(remote)),
                                  asio::use_awaitable);
        }

        auto query(dns::dns_query query, const std::chrono::milliseconds timeout)
                -> asio::awaitable<dns::dns_response> override {
            return asio::co_spawn(strand_, query_on_strand(shared_from_this(), std::move(query), timeout),
                                  asio::use_awaitable);
        };

        auto close() -> asio::awaitable<void> override {
            const auto self = shared_from_this();
            return asio::co_spawn(strand_, self->close_on_strand(), asio::use_awaitable);
        };

    private:
        bool closed_{false};
        std::shared_ptr<dns::datagram_socket> socket_;
        std::unordered_map<std::uint16_t, std::shared_ptr<pending_dns_query>> pending_queries_;
        asio::strand<asio::any_io_executor> strand_;

        auto throw_if_closed() const -> void {
            if (closed_) {
                throw boost::system::system_error{asio::error::operation_aborted};
            }
        }

        static auto receive_loop(std::shared_ptr<dns::datagram_socket> socket,
                                 std::weak_ptr<udp_dns_transport> transport) -> asio::awaitable<void> {
            while (!transport.expired()) {
                constexpr auto receive_buffer_size = 64 * 1024;
                auto buffer = std::array<std::byte, receive_buffer_size>{};

                auto const [error_code, received] = co_await socket->receive(asio::buffer(buffer));

                auto const self = transport.lock();
                if (!self || self->closed_) {
                    co_return;
                }

                if (error_code) {
                    co_await self->close();
                    co_return;
                }

                auto response = dns::dns_response{};

                auto chars =
                        buffer | std::views::take(received) | std::views::transform([](const std::byte byte) -> auto {
                            return static_cast<char>(std::to_integer<unsigned char>(byte));
                        });

                auto instream = std::istringstream{std::string{chars.begin(), chars.end()}, std::ios::binary};

                try {
                    instream >> response;
                } catch (const std::runtime_error &) {
                    continue;
                }

                if (!self->pending_queries_.contains(response.header.id)) {
                    continue;
                }

                auto const pending_query = self->pending_queries_.at(response.header.id);

                if (!response.header.qr || pending_query->get_query().question != response.question) {
                    continue;
                }

                pending_query->get_reply_channel().try_send(boost::system::error_code{}, std::move(response));
            }
        }

        auto query_on_strand(std::shared_ptr<udp_dns_transport> self, dns::dns_query query,
                             const std::chrono::milliseconds timeout) const -> asio::awaitable<dns::dns_response> {
            throw_if_closed();

            const auto executor = co_await asio::this_coro::executor;

            const auto pending_query = std::make_shared<pending_dns_query>(executor, std::move(query));

            const auto registration = pending_registration{self->pending_queries_, pending_query};

            auto packet = asio::streambuf{};
            auto out = std::ostream{&packet};

            try {
                out << pending_query->get_query();
            } catch (...) {
                throw std::runtime_error{std::format("Invalid query")};
            }

            co_await socket_->send(packet.data());

            auto timer = asio::steady_timer{executor, timeout};

            auto recv = pending_query->get_reply_channel().async_receive(asio::as_tuple(asio::use_awaitable));
            auto wait = timer.async_wait(asio::as_tuple(asio::use_awaitable));

            auto result = co_await (std::move(recv) || std::move(wait));

            if (result.index() == 1) {
                if (const auto [timer_error] = std::get<1>(result); timer_error) {
                    throw boost::system::system_error{timer_error};
                }

                throw boost::system::system_error{asio::error::timed_out};
            }

            auto &[error, response] = std::get<0>(result);

            if (error == asio::experimental::error::channel_cancelled) {
                throw boost::system::system_error{asio::error::operation_aborted};
            }

            if (error) {
                throw boost::system::system_error{error};
            }

            co_return std::move(response);
        }

        auto connect_on_strand(const std::shared_ptr<udp_dns_transport> self,
                               const asio::ip::udp::endpoint remote) const -> asio::awaitable<void> {
            throw_if_closed();

            co_await socket_->connect(remote);

            asio::co_spawn(strand_, receive_loop(socket_, self), asio::detached);
        }

        auto close_on_strand() -> asio::awaitable<void> {
            if (std::exchange(closed_, true)) {
                co_return;
            }

            socket_->close();

            for (const auto &pending_query: pending_queries_ | std::views::values) {
                pending_query->get_reply_channel().try_send(boost::system::error_code{asio::error::operation_aborted},
                                                            dns::dns_response{});
            }
        }
    };
} // namespace

namespace tuposoft::asio::dns {
    auto create_udp_dns_transport(const asio::any_io_executor &executor) -> std::shared_ptr<dns_transport> {
        auto socket = std::make_unique<asio_datagram_socket>(executor);
        return std::make_shared<udp_dns_transport>(std::move(socket));
    }

    auto create_udp_dns_transport(std::unique_ptr<datagram_socket> socket) -> std::shared_ptr<dns_transport> {
        return std::make_shared<udp_dns_transport>(std::move(socket));
    }
} // namespace tuposoft::asio::dns
