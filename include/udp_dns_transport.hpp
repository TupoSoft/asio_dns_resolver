#pragma once

#include "dns_transport.hpp"

#include <boost/asio/experimental/channel.hpp>
#include <memory>

#include "dns_query.hpp"
#include "dns_response.hpp"

namespace tuposoft::asio::dns {
    using channel = asio::experimental::channel<void(boost::system::error_code, dns_response)>;

    class pending_dns_query {
        friend class udp_dns_transport;

    public:
        pending_dns_query(const asio::any_io_executor &executor, dns_query query) :
            query{std::move(query)}, reply_channel{executor, 1} {}

    private:
        dns_query query;
        channel reply_channel;
    };

    auto create_udp_dns_transport(const asio::any_io_executor &executor) -> std::shared_ptr<dns_transport>;
} // namespace tuposoft::asio::dns
