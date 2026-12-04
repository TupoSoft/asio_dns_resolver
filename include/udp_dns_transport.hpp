#pragma once

#include "datagram_socket.hpp"
#include "dns_transport.hpp"

namespace tuposoft::asio::dns {
    auto create_udp_dns_transport(const asio::any_io_executor &executor) -> std::shared_ptr<dns_transport>;
    auto create_udp_dns_transport(std::unique_ptr<datagram_socket> socket) -> std::shared_ptr<dns_transport>;
} // namespace tuposoft::asio::dns
