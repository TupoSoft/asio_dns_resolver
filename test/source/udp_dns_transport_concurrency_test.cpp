#include <chrono>
#include <ranges>
#include <thread>

#include "boost/asio.hpp"
#include "gtest/gtest.h"

#include "udp_dns_transport.hpp"

using namespace std::chrono_literals;

namespace asio = boost::asio;
namespace dns = tuposoft::asio::dns;

namespace {
    constexpr auto PACKET_DATA_SIZE = 512;
    constexpr auto MIN_DNS_PACKET_SIZE = 12;
    constexpr unsigned QR_MASK = 0b1000'0000;

    struct packet {
        std::array<std::uint8_t, PACKET_DATA_SIZE> data{};
        std::size_t size{};
        asio::ip::udp::endpoint sender;
    };

    class stop_guard {
        asio::io_context &context_;

    public:
        explicit stop_guard(asio::io_context &context) : context_{context} {}

        stop_guard(const stop_guard &) = delete;
        stop_guard(stop_guard &&) = delete;

        auto operator=(const stop_guard &) -> stop_guard & = delete;
        auto operator=(stop_guard &&) -> stop_guard & = delete;

        ~stop_guard() { context_.stop(); }
    };

    template<std::size_t Count>
    auto serve_queries(asio::ip::udp::socket socket) -> asio::awaitable<void> {
        auto packets = std::array<packet, Count>{};

        for (auto &packet: packets) {
            packet.size =
                    co_await socket.async_receive_from(asio::buffer(packet.data), packet.sender, asio::use_awaitable);

            if (packet.size < MIN_DNS_PACKET_SIZE) {
                throw std::runtime_error(std::format("Invalid DNS packet: received {} bytes, expected at least {}",
                                                     packet.size, MIN_DNS_PACKET_SIZE));
            }
        }

        for (packet &packet: packets) {
            packet.data.at(2) |= QR_MASK;

            co_await socket.async_send_to(asio::buffer(packet.data.data(), packet.size), packet.sender,
                                          asio::use_awaitable);
        }
    }
} // namespace

TEST(udp_dns_transport_concurrency_test, // NOLINT(*-function-cognitive-complexity)
     concurrent_queries_complete_successfully) {
    constexpr auto QUERY_COUNT = 32;

    const auto thread_count = std::thread::hardware_concurrency();

    auto context = asio::io_context{};
    auto server = asio::ip::udp::socket{context, {asio::ip::address_v4::loopback(), 0}};

    const auto endpoint = server.local_endpoint();

    auto serve_future = asio::co_spawn(context, serve_queries<QUERY_COUNT>(std::move(server)), asio::use_future);

    const auto transport = dns::create_udp_dns_transport(context.get_executor());
    auto connected = asio::co_spawn(context, transport->connect(endpoint), asio::use_future);

    const auto guard = asio::make_work_guard(context);
    auto workers = std::vector<std::jthread>{};
    const auto stop = stop_guard{context};

    for (auto i = 0U; i < thread_count; ++i) {
        workers.emplace_back([&context] -> void { context.run(); });
    }

    ASSERT_EQ(connected.wait_for(2s), std::future_status::ready);
    ASSERT_NO_THROW(connected.get());

    auto results = std::array<std::future<dns::dns_response>, QUERY_COUNT>{};
    for (int i = 0; i < QUERY_COUNT; ++i) {
        auto query = dns::dns_query{
                .header =
                        {
                                .id = static_cast<std::uint16_t>(i),
                                .rd = 0x01,
                                .qdcount = 0x01,
                        },
                .question =
                        {
                                .qname = std::format("subdomain{}.example.com", i),
                                .type = dns::qtype::A,
                                .cls = dns::qclass::INET,
                        },
        };

        results.at(i) = asio::co_spawn(context, transport->query(std::move(query), 5s), asio::use_future);
    }

    for (int i = 0; i < QUERY_COUNT; ++i) {
        ASSERT_EQ(results.at(i).wait_for(2s), std::future_status::ready);

        const auto response = results.at(i).get();

        EXPECT_EQ(response.header.id, i);
        EXPECT_TRUE(response.header.qr);
        EXPECT_EQ(response.question.qname, std::format("subdomain{}.example.com", i));
    }

    ASSERT_EQ(serve_future.wait_for(2s), std::future_status::ready);
    ASSERT_NO_THROW(serve_future.get());

    auto close_future = asio::co_spawn(context, transport->close(), asio::use_future);

    ASSERT_EQ(close_future.wait_for(2s), std::future_status::ready);
    ASSERT_NO_THROW(close_future.get());
}
