#include <chrono>

#include "gmock/gmock-function-mocker.h"
#include "resolver.hpp"
#include "udp_dns_transport.hpp"

using namespace std::chrono_literals;

namespace asio = boost::asio;
namespace dns = tuposoft::asio::dns;

namespace {
    class mock_dns_transport final : public dns::dns_transport {
    public:
        MOCK_METHOD(asio::awaitable<void>, connect, (asio::ip::udp::endpoint), // NOLINT(*-use-trailing-return-type)
                    (override));
        MOCK_METHOD(asio::awaitable<dns::dns_response>, query, // NOLINT(*-use-trailing-return-type)
                    (dns::dns_query, std::chrono::milliseconds), (override));
        MOCK_METHOD(asio::awaitable<void>, close, (), (override)); // NOLINT(*-use-trailing-return-type)
    };

    class resolver_test : public testing::Test {
    protected:
        asio::io_context context_;
        std::shared_ptr<mock_dns_transport> transport_ = std::make_shared<mock_dns_transport>();
        std::shared_ptr<dns::resolver> resolver_ = std::make_shared<dns::resolver>(transport_);
    };
} // namespace

TEST_F(resolver_test, cancelled_query_is_not_retried) { // NOLINT(*-function-cognitive-complexity)
    EXPECT_CALL(*transport_, connect(testing::_)).WillOnce([](asio::ip::udp::endpoint) -> asio::awaitable<void> {
        co_return;
    });

    EXPECT_CALL(*transport_, query(testing::_, testing::_))
            .WillOnce([](dns::dns_query, std::chrono::milliseconds) -> asio::awaitable<dns::dns_response> {
                auto timer = asio::steady_timer{co_await asio::this_coro::executor};
                timer.expires_at(asio::steady_timer::time_point::max());
                co_await timer.async_wait(asio::use_awaitable);
                co_return dns::dns_response{};
            });

    auto connected = asio::co_spawn(context_.get_executor(), resolver_->connect("1.1.1.1"), asio::use_future);

    auto cancel = asio::cancellation_signal{};

    context_.poll();

    ASSERT_EQ(connected.wait_for(0s), std::future_status::ready);
    ASSERT_NO_THROW(connected.get());

    context_.restart();

    auto sent = asio::co_spawn(context_.get_executor(), resolver_->query({.name = "example.com", .type = "A"}),
                               asio::bind_cancellation_slot(cancel.slot(), asio::use_future));

    context_.poll();

    ASSERT_EQ(sent.wait_for(0s), std::future_status::timeout);

    cancel.emit(asio::cancellation_type::terminal);

    context_.poll();

    ASSERT_EQ(sent.wait_for(0s), std::future_status::ready);

    try {
        sent.get();
        FAIL() << "Expected aborted operation to throw";
    } catch (const boost::system::system_error &error) {
        EXPECT_EQ(error.code(), asio::error::operation_aborted);
    }
}
