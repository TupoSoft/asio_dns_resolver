#include "udp_dns_transport.hpp"

#include "boost/asio/redirect_error.hpp"
#include "boost/asio/steady_timer.hpp"
#include "boost/asio/use_awaitable.hpp"
#include "datagram_socket.hpp"
#include "gtest/gtest.h"

using namespace std::chrono_literals;

namespace asio = boost::asio;
namespace dns = tuposoft::asio::dns;

namespace {
    constexpr auto DNS_PORT = 53;

    struct socket_state {
        bool connect_started{};
        bool connect_completed{};
        bool suspend_connect{};

        bool send_started{};
        bool send_completed{};
        bool suspend_send{};

        bool receive_started{};
        bool receive_completed{};
        bool receive_suspended{true};

        int close_calls{};
    };

    class fake_datagram_socket final : public dns::datagram_socket {
    public:
        fake_datagram_socket(const asio::any_io_executor &executor, socket_state &state) :
            timer_(executor, asio::steady_timer::time_point::max()), state_(state) {}

        auto get_executor() -> asio::any_io_executor override { return timer_.get_executor(); }

        auto connect(asio::ip::udp::endpoint /*unused*/) -> asio::awaitable<void> override {
            state_.connect_started = true;

            if (state_.suspend_connect) {
                co_await timer_.async_wait(asio::use_awaitable);
            }

            state_.connect_completed = true;

            co_return;
        }

        auto send(asio::const_buffer /*unused*/) -> asio::awaitable<void> override {
            state_.send_started = true;

            if (state_.suspend_send) {
                co_await timer_.async_wait(asio::use_awaitable);
            }

            state_.send_completed = true;

            co_return;
        }

        auto receive(asio::mutable_buffer /*unused*/)
                -> asio::awaitable<std::pair<boost::system::error_code, std::size_t>> override {
            state_.receive_started = true;

            auto error = boost::system::error_code{};

            if (state_.receive_suspended) {
                co_await timer_.async_wait(asio::redirect_error(asio::use_awaitable, error));
            }

            state_.receive_completed = true;

            co_return std::pair{error, std::size_t{}};
        }

        auto close() noexcept -> void override {
            ++state_.close_calls;

            timer_.cancel();
        };

    private:
        asio::steady_timer timer_;
        socket_state &state_;
    };

    class udp_dns_transport_test : public testing::Test {
    protected:
        socket_state state_{}; // NOLINT(*-non-private-member-variables-in-classes)
        asio::io_context context_{}; // NOLINT(*-non-private-member-variables-in-classes)
        std::shared_ptr<dns::dns_transport> transport_ = // NOLINT(*-non-private-member-variables-in-classes)
                dns::create_udp_dns_transport(std::make_unique<fake_datagram_socket>(context_.get_executor(), state_));

        auto connect() -> void { // NOLINT(*-function-cognitive-complexity)
            auto connected =
                    asio::co_spawn(context_.get_executor(),
                                   transport_->connect({asio::ip::address_v4::loopback(), DNS_PORT}), asio::use_future);

            context_.poll();

            ASSERT_EQ(connected.wait_for(0s), std::future_status::ready);
            ASSERT_TRUE(state_.connect_completed);
            ASSERT_NO_THROW(connected.get());
            ASSERT_TRUE(state_.receive_started);
            ASSERT_FALSE(state_.receive_completed);
            ASSERT_FALSE(context_.stopped());
        }

        auto expect_receive_loop_stopped() -> void {
            EXPECT_EQ(state_.close_calls, 1);

            context_.poll();

            EXPECT_TRUE(state_.receive_completed);
            EXPECT_TRUE(context_.stopped());
        }

        auto close() -> void {
            auto close_future = asio::co_spawn(context_.get_executor(), transport_->close(), asio::use_future);

            context_.poll();

            ASSERT_EQ(close_future.wait_for(0s), std::future_status::ready);
            ASSERT_NO_THROW(close_future.get());
        }

        auto start_query(const asio::cancellation_slot slot = {}) -> std::future<dns::dns_response> {
            auto query = dns::dns_query{
                    .header =
                            {
                                    .id = 0x00,
                                    .rd = 0x01,
                                    .qdcount = 0x01,
                            },
                    .question =
                            {
                                    .qname = "example.com",
                                    .type = dns::qtype::A,
                                    .cls = dns::qclass::INET,
                            },
            };

            return asio::co_spawn(context_.get_executor(), transport_->query(std::move(query), 5s),
                                  asio::bind_cancellation_slot(slot, asio::use_future));
        }

        auto expect_only_first_query_aborted() -> void { // NOLINT(*-function-cognitive-complexity)
            connect();

            auto signal = asio::cancellation_signal{};

            auto first = start_query(signal.slot());
            auto const second = start_query();

            context_.poll();

            ASSERT_EQ(first.wait_for(0s), std::future_status::timeout);
            ASSERT_EQ(second.wait_for(0s), std::future_status::timeout);
            ASSERT_TRUE(state_.send_started);

            signal.emit(asio::cancellation_type::terminal);
            context_.poll();

            ASSERT_EQ(first.wait_for(0s), std::future_status::ready);
            ASSERT_EQ(second.wait_for(0s), std::future_status::timeout);

            try {
                first.get();
                FAIL() << "Expected the first query to be aborted";
            } catch (const boost::system::system_error &err) {
                ASSERT_EQ(err.code(), asio::error::operation_aborted);
            }

            EXPECT_EQ(state_.close_calls, 0);
            EXPECT_FALSE(state_.receive_completed);

            close();
        }
    };
} // namespace

TEST_F(udp_dns_transport_test, destruction_stops_receive_loop) {
    connect();

    transport_.reset();

    expect_receive_loop_stopped();
}

TEST_F(udp_dns_transport_test, close_stops_receive_loop) {
    connect();

    close();

    expect_receive_loop_stopped();
}

TEST_F(udp_dns_transport_test, close_aborts_pending_queries) {
    connect();

    auto first = start_query();
    auto second = start_query();

    context_.poll();

    ASSERT_EQ(first.wait_for(0s), std::future_status::timeout);
    ASSERT_EQ(second.wait_for(0s), std::future_status::timeout);

    close();

    expect_receive_loop_stopped();

    auto const expect_aborted = [](std::future<dns::dns_response> &response) -> void {
        ASSERT_EQ(response.wait_for(0s), std::future_status::ready);

        try {
            response.get();
            FAIL() << "Expected close() to abort the pending query";
        } catch (const boost::system::system_error &err) {
            ASSERT_EQ(err.code(), asio::error::operation_aborted);
        }
    };

    {
        SCOPED_TRACE("First query (ID 0x01)");
        expect_aborted(first);
    }
    {
        SCOPED_TRACE("Second query (ID 0x02)");
        expect_aborted(second);
    }
}

TEST_F(udp_dns_transport_test, close_is_idempotent) {
    connect();
    close();
    context_.restart();
    close();
    expect_receive_loop_stopped();
}

TEST_F(udp_dns_transport_test, query_after_close_fails) {
    connect();
    close();
    context_.restart();

    auto query_result = start_query();

    context_.poll();

    ASSERT_EQ(query_result.wait_for(0s), std::future_status::ready);

    try {
        query_result.get();
        FAIL() << "Expected query to fail after close()";
    } catch (const boost::system::system_error &err) {
        ASSERT_EQ(err.code(), asio::error::operation_aborted);
    }
}

TEST_F(udp_dns_transport_test, connect_after_close_fails) {
    close();

    context_.restart();

    auto connect_result =
            asio::co_spawn(context_.get_executor(), transport_->connect({asio::ip::address_v4::loopback(), DNS_PORT}),
                           asio::use_future);

    context_.poll();

    ASSERT_EQ(connect_result.wait_for(0s), std::future_status::ready);

    try {
        connect_result.get();
        FAIL() << "Expected connect() to fail after close()";
    } catch (const boost::system::system_error &err) {
        ASSERT_EQ(err.code(), asio::error::operation_aborted);
    }
}

TEST_F(udp_dns_transport_test, close_during_connect) {
    state_.suspend_connect = true;

    auto connect_result =
            asio::co_spawn(context_.get_executor(), transport_->connect({asio::ip::address_v4::loopback(), DNS_PORT}),
                           asio::use_future);

    context_.poll();

    ASSERT_EQ(connect_result.wait_for(0s), std::future_status::timeout);

    close();

    context_.poll();

    ASSERT_EQ(connect_result.wait_for(0s), std::future_status::ready);

    try {
        connect_result.get();
        FAIL() << "Expected connect() to throw during close()";
    } catch (const boost::system::system_error &err) {
        ASSERT_EQ(err.code(), asio::error::operation_aborted);
    }
}

TEST_F(udp_dns_transport_test, close_during_send) {
    connect();

    auto query_result = start_query();

    state_.suspend_send = true;

    context_.poll();

    ASSERT_EQ(query_result.wait_for(0s), std::future_status::timeout);
    ASSERT_TRUE(state_.send_started);

    close();

    expect_receive_loop_stopped();

    ASSERT_EQ(query_result.wait_for(0s), std::future_status::ready);

    try {
        query_result.get();
        FAIL() << "Expected send() to fail after close()";
    } catch (const boost::system::system_error &err) {
        ASSERT_EQ(err.code(), asio::error::operation_aborted);
    }
}

TEST_F(udp_dns_transport_test, cancel_pending_query) { // NOLINT(*-function-cognitive-complexity)
    expect_only_first_query_aborted();
}

TEST_F(udp_dns_transport_test, cancel_during_send) { // NOLINT(*-function-cognitive-complexity)
    state_.suspend_send = true;
    expect_only_first_query_aborted();
}
