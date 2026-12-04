#pragma once

#include "dns_transport.hpp"

#include <boost/asio/experimental/channel.hpp>
#include <memory>

#include "datagram_socket.hpp"
#include "dns_query.hpp"
#include "dns_response.hpp"

namespace tuposoft::asio::dns {
    auto create_udp_dns_transport(const asio::any_io_executor &executor) -> std::shared_ptr<dns_transport>;
    auto create_udp_dns_transport(std::unique_ptr<datagram_socket> socket) -> std::shared_ptr<dns_transport>;
} // namespace tuposoft::asio::dns
