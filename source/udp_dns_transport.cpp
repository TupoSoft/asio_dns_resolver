#include "udp_dns_transport.hpp"

#include <ranges>

#include "boost/asio/experimental/awaitable_operators.hpp"

#include <utility>

namespace tuposoft::asio::dns {
    namespace asio = boost::asio;

    namespace {
        class pending_registration {
            std::uint16_t query_id_;
            std::unordered_map<std::uint16_t, std::shared_ptr<pending_dns_query>> &entries_;

        public:
            pending_registration(const pending_registration &) = delete;
            pending_registration(pending_registration &&) = delete;

            auto operator=(const pending_registration &) -> pending_registration & = delete;
            auto operator=(pending_registration &&) -> pending_registration & = delete;

            pending_registration(decltype(entries_) entries, const decltype(query_id_) query_id) :
                query_id_(query_id), entries_(entries) {}

            ~pending_registration() { entries_.erase(query_id_); }
        };
    } // namespace

    class udp_dns_transport final : public dns_transport {
    public:
        explicit udp_dns_transport(const asio::any_io_executor &executor) : socket_(executor) {}

        auto connect(const asio::ip::udp::endpoint remote) -> asio::awaitable<void> override {
            co_await socket_.async_connect(remote, asio::use_awaitable);
        }

        auto send(std::span<const std::byte> bytes) -> asio::awaitable<void> override {
            co_await socket_.async_send(asio::buffer(bytes), asio::use_awaitable);
        }

        auto query(dns_query query, const std::chrono::milliseconds timeout) -> asio::awaitable<dns_response> override {
            using asio::experimental::awaitable_operators::operator||;

            auto packet = asio::streambuf{};
            auto out = std::ostream{&packet};
            out << query;

            const auto executor = co_await asio::this_coro::executor;

            const auto query_id = query.header.id;
            const auto pending_query = std::make_shared<pending_dns_query>(executor, std::move(query));

            if (const auto inserted = pending_queries_.try_emplace(query_id, pending_query).second; !inserted) {
                throw std::runtime_error{std::format("DNS transaction ID {} is already in use!", query_id)};
            }

            const auto registration = pending_registration{pending_queries_, query_id};

            co_await socket_.async_send(packet.data(), asio::use_awaitable);

            auto timer = asio::steady_timer{executor, timeout};

            auto const result =
                    co_await (pending_query->reply_channel.async_receive(asio::as_tuple(asio::use_awaitable)) ||
                              timer.async_wait(asio::as_tuple(asio::use_awaitable)));

            if (result.index() == 1) {
                if (const auto [timer_error] = std::get<1>(result); timer_error) {
                    throw boost::system::system_error{timer_error};
                }

                throw boost::system::system_error{asio::error::timed_out};
            }

            auto [error, response] = std::get<0>(result);
            if (error) {
                throw boost::system::system_error{error};
            }

            co_return std::move(response);
        };

        auto receive(std::span<std::byte> buffer, const std::chrono::milliseconds timeout)
                -> asio::awaitable<std::pair<boost::system::error_code, std::size_t>> override {
            using asio::experimental::awaitable_operators::operator||;

            asio::steady_timer timer{socket_.get_executor(), timeout};

            auto recv = socket_.async_receive(asio::buffer(buffer), asio::as_tuple(asio::use_awaitable));
            auto wait = timer.async_wait(asio::as_tuple(asio::use_awaitable));

            auto result = co_await (std::move(recv) || std::move(wait));

            if (result.index() == 1) {
                co_return std::pair<boost::system::error_code, std::size_t>{
                        asio::error::timed_out,
                        std::size_t{0},
                };
            }

            auto [error_code, buf_size] = std::get<0>(result);
            timer.cancel();

            co_return std::pair{error_code, buf_size};
        }

        auto receive_loop() -> asio::awaitable<void> override {
            while (!stopped_) {
                constexpr auto receive_buffer_size = 64 * 1024;
                auto buffer = std::array<std::byte, receive_buffer_size>{};
                auto error_code = boost::system::error_code{};

                auto const received = co_await socket_.async_receive(
                        asio::buffer(buffer), asio::redirect_error(asio::use_awaitable, error_code));

                if (error_code) {
                    continue;
                }

                auto response = dns_response{};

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

                if (!pending_queries_.contains(response.header.id)) {
                    continue;
                }

                auto const pending_query = pending_queries_.at(response.header.id);

                if (!response.header.qr || pending_query->query.question != response.question) {
                    continue;
                }

                pending_query->reply_channel.try_send(boost::system::error_code{}, std::move(response));
            }
        };

    private:
        bool stopped_{false};
        asio::ip::udp::socket socket_;
        std::unordered_map<std::uint16_t, std::shared_ptr<pending_dns_query>> pending_queries_;
    };

    auto create_udp_dns_transport(const asio::any_io_executor &executor) -> std::shared_ptr<dns_transport> {
        return std::make_shared<udp_dns_transport>(executor);
    }
} // namespace tuposoft::asio::dns
