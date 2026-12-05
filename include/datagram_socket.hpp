#pragma once

#include "boost/asio/any_io_executor.hpp"
#include "boost/asio/awaitable.hpp"
#include "boost/asio/ip/udp.hpp"

namespace tuposoft::asio::dns {
    namespace asio = boost::asio;

    class datagram_socket {
    public:
        virtual ~datagram_socket() = default;

        datagram_socket(const datagram_socket &) = delete;
        datagram_socket(datagram_socket &&) = delete;

        auto operator=(const datagram_socket &) -> datagram_socket & = delete;
        auto operator=(datagram_socket &&) -> datagram_socket & = delete;

        virtual auto get_executor() -> asio::any_io_executor = 0;
        virtual auto connect(asio::ip::udp::endpoint) -> asio::awaitable<void> = 0;
        virtual auto send(asio::const_buffer) -> asio::awaitable<void> = 0;
        virtual auto receive(asio::mutable_buffer)
                -> asio::awaitable<std::pair<boost::system::error_code, std::size_t>> = 0;
        virtual auto close() noexcept -> void = 0;

    protected:
        datagram_socket() = default;
    };
} // namespace tuposoft::asio::dns
