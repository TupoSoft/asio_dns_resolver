#pragma once

#include "dns_transport.hpp"
#include "gmock/gmock-function-mocker.h"

namespace tuposoft::asio::dns {
    class mock_dns_transport : public dns_transport {
    public:
        MOCK_METHOD(asio::awaitable<void>, connect, (asio::ip::udp::endpoint), // NOLINT(*-use-trailing-return-type)
                    (override));

        MOCK_METHOD(asio::awaitable<void>, send, (std::span<const std::byte>), // NOLINT(*-use-trailing-return-type)
                    (override));

        MOCK_METHOD((asio::awaitable<std::pair<boost::system::error_code, std::size_t>>),
                    receive, // NOLINT(*-use-trailing-return-type)
                    (std::span<std::byte>, std::chrono::milliseconds), (override));
    };
} // namespace tuposoft::asio::dns
