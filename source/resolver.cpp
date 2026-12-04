#include "resolver.hpp"
#include "udp_dns_transport.hpp"

#include <random>

using namespace tuposoft::asio::dns;

auto udp_dns_transport::connect(const std::string server) const -> asio::awaitable<void> {
    constexpr auto DNS_PORT = 53;

    const auto executor = co_await asio::this_coro::executor;
    co_await transport_->connect({asio::ip::address::from_string(server), DNS_PORT});
}

auto udp_dns_transport::query(const query_params params) const -> asio::awaitable<std::vector<dns_answer>> {
    const auto &[name, type] = params;
    const auto query = create_query(params);
    co_return co_await exchange_with_retries(query);
}

auto udp_dns_transport::response_matches_query(const dns_response &response, const dns_query &query) -> bool {
    return response.header.id == query.header.id && response.question == query.question;
}

auto udp_dns_transport::generate_id() -> decltype(generate_id()) {
    static std::random_device rand;
    static std::mt19937 gen(rand());
    return std::uniform_int_distribution<std::uint16_t>(0, std::numeric_limits<std::uint16_t>::max())(gen);
}

constexpr auto udp_dns_transport::parse_query_type(const std::string_view value) -> std::optional<qtype> {
    constexpr auto mapping = std::to_array<std::pair<std::string_view, qtype>>({
            {"A", qtype::A},
            {"AAAA", qtype::AAAA},
            {"CNAME", qtype::CNAME},
            {"DNSKEY", qtype::DNSKEY},
            {"DS", qtype::DS},
            {"MX", qtype::MX},
            {"NS", qtype::NS},
            {"NSEC", qtype::NSEC},
            {"PTR", qtype::PTR},
            {"RRSIG", qtype::RRSIG},
            {"SOA", qtype::SOA},
            {"SRV", qtype::SRV},
            {"TXT", qtype::TXT},
    });

    for (const auto &[name, type]: mapping) {
        if (name == value) {
            return type;
        }
    }

    return std::nullopt;
}

auto udp_dns_transport::create_query(const query_params &params) const -> dns_query {
    const auto &[name, type] = params;

    const auto parsed_type = parse_query_type(type);
    if (!parsed_type) {
        throw std::invalid_argument{"Unsupported DNS record type"};
    }

    return {
            .header =
                    {
                            .id = generate_id_(),
                            .rd = 0x01,
                            .qdcount = 0x01,
                    },
            .question =
                    {
                            .qname = name,
                            .type = *parsed_type,
                            .cls = qclass::INET,
                    },
    };
}

auto udp_dns_transport::exchange_with_retries(const dns_query query) const -> asio::awaitable<std::vector<dns_answer>> {
    auto curr_retry_count = 0;

    while (curr_retry_count++ < max_retry_count) {
        try {
            const auto response = co_await transport_->query(
                    query, std::chrono::duration_cast<std::chrono::milliseconds>(timeout_seconds));

            co_return response.answers;
        } catch (...) {
            if (curr_retry_count == max_retry_count) {
                throw;
            }
        }
    }

    throw std::runtime_error(fmt::format("Timeout while waiting for UDP response"));
}

auto udp_dns_transport::reverse_qname(const std::string &name) -> std::string {
    auto iss = std::istringstream{name};
    auto segment = std::string{};
    auto segments = std::vector<std::string>{};

    while (std::getline(iss, segment, '.')) {
        segments.push_back(segment);
    }

    std::ranges::reverse(segments);

    auto reversed_ip = std::string{};
    for (const auto &seg: segments) {
        reversed_ip += seg + '.';
    }

    return reversed_ip;
}

udp_dns_transport::udp_dns_transport(const asio::any_io_executor &executor) :
    udp_dns_transport(create_udp_dns_transport(executor)) {}
