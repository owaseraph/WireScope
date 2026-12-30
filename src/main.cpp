#include "wirescope/decoder.hpp"
#include "wirescope/dns_parser.hpp"
#include "wirescope/http_parser.hpp"
#include "wirescope/pcap_io.hpp"
#include "wirescope/tcp_reassembler.hpp"
#include "wirescope/tcp_tracker.hpp"
#include "wirescope/tls_parser.hpp"
#include "wirescope/wireless_reassembler.hpp"

#include <algorithm>
#include <array>
#include <charconv>
#include <csignal>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <deque>
#include <limits>
#include <optional>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <variant>
#include <vector>
#include <system_error>
#ifdef WIRESCOPE_HAS_LIBPCAP
#include <pcap/pcap.h>
#endif

namespace {
volatile std::sig_atomic_t stop_requested=0;
void on_signal(int){stop_requested=1;}
std::string running_executable_path(const char* argument_zero) {
#ifdef __linux__
    std::error_code error;
    const auto path = std::filesystem::read_symlink("/proc/self/exe", error);
    if (!error && !path.empty()) return path.string();
#endif
    return argument_zero == nullptr ? std::string{"wirescope"} : std::string{argument_zero};
}
struct Options {
    std::string input,interface_name,filter,json_path,csv_path,timeout_label{"300s"};
    std::uint64_t timeout_us{300000000};
    std::size_t max_history_packets{100'000U};
    bool promiscuous{},list_interfaces{},help{},quiet{};
};
struct Term {std::string kind,value;};
struct PacketFilter {
    std::vector<Term> terms;
#ifdef WIRESCOPE_HAS_LIBPCAP
    bpf_program compiled{};
    bool has_compiled{};
    mutable bool warned_wireless_bpf{};
    ~PacketFilter() { if (has_compiled) pcap_freecode(&compiled); }
    bool compile_bpf(const std::string& expression, std::string& error) {
        pcap_t* dead = pcap_open_dead(DLT_EN10MB, 262144);
        if (dead == nullptr) { error = "pcap_open_dead failed"; return false; }
        const int status = pcap_compile(dead, &compiled, expression.c_str(), 1, PCAP_NETMASK_UNKNOWN);
        if (status != 0) error = pcap_geterr(dead);
        pcap_close(dead);
        has_compiled = status == 0;
        return has_compiled;
    }
    bool matches(const wirescope::PacketSummary& p, const wirescope::CapturedPacket& raw) const {
        if (!wirescope::is_ethernet(raw.link_type) && !p.wireless) return true;
        if (p.wireless && has_compiled) {
            if (!warned_wireless_bpf) {
                std::cerr << "Warning: libpcap BPF filters are Ethernet-specific; wireless packets are skipped.\n";
                warned_wireless_bpf = true;
            }
            return false;
        }
        if (has_compiled) {
            pcap_pkthdr h{};
            h.caplen = static_cast<bpf_u_int32>(raw.bytes.size());
            h.len = raw.wire_length;
            h.ts.tv_sec = static_cast<decltype(h.ts.tv_sec)>(raw.timestamp_us / 1000000U);
            h.ts.tv_usec = static_cast<decltype(h.ts.tv_usec)>(raw.timestamp_us % 1000000U);
            return pcap_offline_filter(&compiled, &h, raw.bytes.data()) != 0;
        }
#else
    bool matches(const wirescope::PacketSummary& p, const wirescope::CapturedPacket& raw) const {
        if (!wirescope::is_ethernet(raw.link_type) && !p.wireless) return true;
#endif
        const auto* v4=p.ipv4?&*p.ipv4:nullptr;const auto* v6=p.ipv6?&*p.ipv6:nullptr;
        const std::string src=v4?v4->source_address:(v6?v6->source_address:"");
        const std::string dst=v4?v4->destination_address:(v6?v6->destination_address:"");
        const std::uint8_t proto=v4?v4->protocol:(v6?v6->upper_layer_protocol:0U);
        const wirescope::TransportInfo* tr=nullptr;if(v4&&v4->transport)tr=&*v4->transport;if(v6&&v6->transport)tr=&*v6->transport;
        std::uint16_t sp=0,dp=0;bool tcp=false,udp=false;
        if(tr){if(const auto* t=std::get_if<wirescope::TcpInfo>(tr)){tcp=true;sp=t->source_port;dp=t->destination_port;}if(const auto* u=std::get_if<wirescope::UdpInfo>(tr)){udp=true;sp=u->source_port;dp=u->destination_port;}}
        for(const auto& t:terms){
            if(t.kind=="tcp"&&!tcp) return false;
            if(t.kind=="udp"&&!udp) return false;
            if(t.kind=="ip"&&!v4) return false;
            if(t.kind=="ip6"&&!v6) return false;
            if(t.kind=="icmp6"&&proto!=58U)return false;
            if(t.kind=="port"||t.kind=="srcport"||t.kind=="dstport") {if(p.wireless&&!p.wireless->network_payload_offset)return false;unsigned n=0;auto [e,ec]=std::from_chars(t.value.data(),t.value.data()+t.value.size(),n);if(ec!=std::errc{}||e!=t.value.data()+t.value.size()||n>65535U)return false;const auto port=static_cast<std::uint16_t>(n);if(t.kind=="port"&&sp!=port&&dp!=port)return false;if(t.kind=="srcport"&&sp!=port)return false;if(t.kind=="dstport"&&dp!=port)return false;}
            if(t.kind=="host"&&src!=t.value&&dst!=t.value)return false;
        }return true;
    }
};
std::vector<std::string> words(std::string_view s){std::istringstream in{std::string(s)};std::vector<std::string> out;std::string x;while(in>>x)out.push_back(x);return out;}
bool parse_filter(const std::string& s,PacketFilter& f,std::string& err){auto w=words(s);for(std::size_t i=0;i<w.size();){if(w[i]=="and"){++i;continue;}if(w[i]=="tcp"||w[i]=="udp"||w[i]=="ip"||w[i]=="ip6"||w[i]=="icmp6"){f.terms.push_back({w[i],{}});++i;if(i<w.size()&&w[i]=="port"){if(i+1>=w.size()){err="expected port number after 'port'";return false;}f.terms.push_back({"port",w[i+1]});i+=2;}continue;}if(w[i]=="port"){if(i+1>=w.size()){err="expected port number";return false;}f.terms.push_back({"port",w[i+1]});i+=2;continue;}if(w[i]=="src"||w[i]=="dst"){if(i+2>=w.size()||w[i+1]!="port"){err="expected 'src port N' or 'dst port N'";return false;}f.terms.push_back({w[i]+"port",w[i+2]});i+=3;continue;}if(w[i]=="host"){if(i+1>=w.size()){err="expected host address";return false;}f.terms.push_back({"host",w[i+1]});i+=2;continue;}err="unsupported filter token: "+w[i]+" (supported: tcp, udp, ip, ip6, icmp6, port N, src/dst port N, host IP)";return false;}return true;}
bool parse_duration(std::string s,std::uint64_t& us){std::uint64_t mult=1000000;std::string_view v=s;if(v.ends_with("ms")){mult=1000;v.remove_suffix(2);}else if(v.ends_with("s")){mult=1000000;v.remove_suffix(1);}else if(v.ends_with("m")){mult=60000000;v.remove_suffix(1);}else if(v.ends_with("h")){mult=3600000000ULL;v.remove_suffix(1);}std::uint64_t n{};auto [p,e]=std::from_chars(v.data(),v.data()+v.size(),n);if(e!=std::errc{}||p!=v.data()+v.size()||n>UINT64_MAX/mult)return false;us=n*mult;return true;}
 void usage(const char* exe){std::cout<<"WireScope — C++20 packet analyzer\n\nUsage: "<<exe<<" [options] <capture.pcap>\n\nOptions:\n  -r, --read FILE          Read classic PCAP file\n  -i, --interface NAME    Live capture on Linux interface\n      --list-interfaces   List network interfaces\n      --filter EXPR       Filter: tcp, udp, ip, ip6, icmp6, port N,\n                          src/dst port N, host IP; combine with 'and'\n      --idle-timeout TIME TCP idle timeout (ms, s, m, h; default 300s)\n      --history-packets N Retain at most N packet summaries (default 100000)\n      --promiscuous       Enable promiscuous mode for live capture\n      --no-promiscuous    Disable promiscuous mode (default)\n      --export-json FILE  Write report with explicit history completeness\n      --export-csv FILE   Write retained packet summaries as CSV\n      --quiet             Suppress per-packet console output\n  -h, --help              Show this help\n\nExamples:\n  "<<exe<<" tcp-test.pcap\n  "<<exe<<" --filter 'tcp and port 8080' tcp-test.pcap\n  "<<exe<<" -i lo --filter 'udp port 53'\n  "<<exe<<" capture.pcap --history-packets 50000 --export-json report.json\n";}
bool parse_args(int argc,char**argv,Options&o,std::string&err){for(int i=1;i<argc;++i){std::string a=argv[i];auto value=[&](std::string&dst){if(i+1>=argc){err="missing value after "+a;return false;}dst=argv[++i];return true;};if(a=="-h"||a=="--help")o.help=true;else if(a=="--list-interfaces")o.list_interfaces=true;else if(a=="--promiscuous")o.promiscuous=true;else if(a=="--no-promiscuous")o.promiscuous=false;else if(a=="--quiet")o.quiet=true;else if(a=="-r"||a=="--read"){if(!value(o.input))return false;}else if(a=="-i"||a=="--interface"){if(!value(o.interface_name))return false;}else if(a=="--filter"){if(!value(o.filter))return false;}else if(a=="--export-json"){if(!value(o.json_path))return false;}else if(a=="--export-csv"){if(!value(o.csv_path))return false;}else if(a=="--history-packets"){std::string text;if(!value(text))return false;std::uint64_t count{};auto [end,ec]=std::from_chars(text.data(),text.data()+text.size(),count);if(ec!=std::errc{}||end!=text.data()+text.size()||count>std::numeric_limits<std::size_t>::max()){err="invalid packet history limit";return false;}o.max_history_packets=static_cast<std::size_t>(count);}else if(a=="--idle-timeout"){if(!value(o.timeout_label))return false;if(!parse_duration(o.timeout_label,o.timeout_us)){err="invalid idle timeout";return false;}}else if(!a.empty()&&a[0]=='-'){err="unknown option: "+a;return false;}else if(o.input.empty())o.input=a;else{err="more than one input capture was specified";return false;}}if(o.input.empty()&&o.interface_name.empty()&&!o.list_interfaces&&!o.help){err="specify a capture file or --interface";return false;}if(!o.input.empty()&&!o.interface_name.empty()){err="choose offline file or live capture, not both";return false;}return true;}

struct PacketRow {std::uint64_t number{},timestamp{};std::size_t caplen{};std::uint32_t wirelen{};std::string src,dst,network_source,network_destination,protocol,error,info;std::uint16_t sport{},dport{},ether_type{};std::optional<std::uint8_t> network_version;wirescope::LinkType link_type;std::optional<wirescope::WirelessPacketInfo> wireless;std::optional<wirescope::WirelessFragmentObservation> wireless_fragment;};
struct DnsRow {wirescope::Endpoint src,dst;wirescope::DnsMessage message;};
struct StreamAnalysis {std::size_t index{};wirescope::Endpoint src,dst;std::vector<wirescope::HttpMessage> http;std::optional<wirescope::TlsClientHello> tls;};
 struct Context {wirescope::TcpConnectionTracker tracker;wirescope::TcpStreamReassembler reassembler;wirescope::WirelessReassembler wireless_reassembler;wirescope::CaptureStatistics capture_statistics;std::deque<PacketRow> packets;std::deque<DnsRow> dns;std::deque<std::size_t> dns_estimated_bytes;std::uint64_t count{},wire_bytes{},packet_history_evicted{},packet_history_omitted{},dns_evicted{},latest_timestamp{},timeout_us{300000000};std::size_t dns_retained_bytes{};bool has_timestamp{},live_capture{};std::size_t max_history_packets{100'000U};PacketFilter filter;bool quiet{};};
 constexpr std::size_t max_cli_dns_observations=10'000U;
 constexpr std::size_t max_cli_dns_bytes=16U*1024U*1024U;
 std::size_t estimate_dns_bytes(const wirescope::DnsMessage& message) {
     std::size_t total=sizeof(wirescope::DnsMessage);
     const auto add=[&total](std::size_t value) {
         total=value>std::numeric_limits<std::size_t>::max()-total
             ? std::numeric_limits<std::size_t>::max() : total+value;
     };
     for(const auto& question:message.questions) {
         add(sizeof(wirescope::DnsQuestion));
         add(question.name.size());
     }
     const auto records=[&add](const auto& values) {
         for(const auto& record:values) {
             add(sizeof(wirescope::DnsRecord));
             add(record.name.size());
             add(record.value.size());
         }
     };
     records(message.answers);
     records(message.authorities);
     records(message.additional);
     return total;
 }
struct PayloadView {wirescope::Endpoint src,dst;std::span<const std::uint8_t> data;};
std::optional<PayloadView> transport_payload(const wirescope::PacketSummary&p,std::span<const std::uint8_t> frame,bool want_tcp){
  const std::size_t net=p.wireless&&p.wireless->network_payload_offset?*p.wireless->network_payload_offset:14U+p.vlan_tags.size()*4U;std::string sa,da;std::size_t hlen=0,transport=0;const wirescope::TransportInfo* tr=nullptr;
 if(p.ipv4){const auto&ip=*p.ipv4;if(ip.fragment_offset!=0||ip.more_fragments||!ip.transport)return std::nullopt;tr=&*ip.transport;sa=ip.source_address;da=ip.destination_address;hlen=ip.header_length;if(ip.total_length<hlen)return std::nullopt;transport=ip.total_length-hlen;}
 else if(p.ipv6){const auto&ip=*p.ipv6;if(ip.fragment||!ip.transport||ip.header_length<40U)return std::nullopt;tr=&*ip.transport;sa=ip.source_address;da=ip.destination_address;hlen=ip.header_length;const auto ext=hlen-40U;if(ip.payload_length<ext)return std::nullopt;transport=ip.payload_length-ext;}
 else return std::nullopt;
 std::size_t hdr=0;std::uint16_t sp=0,dp=0;
 if(want_tcp){auto*t=std::get_if<wirescope::TcpInfo>(tr);if(!t||t->header_length>transport)return std::nullopt;hdr=t->header_length;sp=t->source_port;dp=t->destination_port;}
 else{auto*u=std::get_if<wirescope::UdpInfo>(tr);if(!u||u->length<8U||u->length>transport)return std::nullopt;hdr=8;transport=u->length;sp=u->source_port;dp=u->destination_port;}
 if(net>frame.size()||hlen>frame.size()-net) return std::nullopt;
 const auto off=net+hlen;
 if(hdr>frame.size()-off) return std::nullopt;
 const auto po=off+hdr;
 const auto declared=transport-hdr;
 const auto captured=std::min(declared,frame.size()-po);
 return PayloadView{{sa,sp},{da,dp},frame.subspan(po,captured)};
}
 std::string protocol_of(const wirescope::PacketSummary&p){return wirescope::packet_protocol_name(p);}
 void print_packet(const PacketRow&r,const wirescope::PacketSummary&p){std::cout<<'#'<<r.number<<"  ts="<<r.timestamp<<"us  caplen="<<r.caplen<<" wirelen="<<r.wirelen<<'\n';if(p.wireless){std::cout<<"    "<<r.protocol<<"  "<<r.src<<" -> "<<r.dst<<"  "<<wirescope::packet_info_string(p)<<'\n';}else if(!r.error.empty()&&r.error.starts_with("unsupported "))std::cout<<"    Link      "<<r.error<<'\n';else std::cout<<"    Ethernet  "<<p.source_mac<<" -> "<<p.destination_mac<<"  ether=0x"<<std::hex<<p.ether_type<<std::dec<<'\n';if(p.ipv4)std::cout<<"    IPv4      "<<p.ipv4->source_address<<" -> "<<p.ipv4->destination_address<<"  ttl="<<unsigned(p.ipv4->ttl)<<"  protocol="<<unsigned(p.ipv4->protocol)<<'\n';if(p.ipv6)std::cout<<"    IPv6      "<<p.ipv6->source_address<<" -> "<<p.ipv6->destination_address<<"  hop_limit="<<unsigned(p.ipv6->hop_limit)<<"  payload="<<p.ipv6->payload_length<<" B\n";if(p.ipv4&&p.ipv4->transport){if(auto*t=std::get_if<wirescope::TcpInfo>(&*p.ipv4->transport))std::cout<<"    TCP       "<<t->source_port<<" -> "<<t->destination_port<<" flags="<<wirescope::format_tcp_flags(t->flags)<<" seq="<<t->sequence_number<<'\n';else if(auto*u=std::get_if<wirescope::UdpInfo>(&*p.ipv4->transport))std::cout<<"    UDP       "<<u->source_port<<" -> "<<u->destination_port<<" length="<<u->length<<'\n';}else if(p.ipv6&&p.ipv6->transport){if(auto*t=std::get_if<wirescope::TcpInfo>(&*p.ipv6->transport))std::cout<<"    TCP       "<<t->source_port<<" -> "<<t->destination_port<<" flags="<<wirescope::format_tcp_flags(t->flags)<<" seq="<<t->sequence_number<<'\n';else if(auto*u=std::get_if<wirescope::UdpInfo>(&*p.ipv6->transport))std::cout<<"    UDP       "<<u->source_port<<" -> "<<u->destination_port<<" length="<<u->length<<'\n';}if(!p.parse_error.empty()&&!p.parse_error.starts_with("unsupported ")&&!p.wireless)std::cout<<"    Parse     "<<p.parse_error<<'\n';}
  bool process(Context&c,const wirescope::CapturedPacket& raw){const auto frame=std::span<const std::uint8_t>(raw.bytes);auto summary=wirescope::decode_packet(raw.link_type,frame,raw.wire_length);if(!c.filter.matches(summary,raw))return true;++c.count;c.latest_timestamp=c.has_timestamp?std::max(c.latest_timestamp,raw.timestamp_us):raw.timestamp_us;c.has_timestamp=true;c.tracker.observe(summary,raw.timestamp_us);static_cast<void>(c.reassembler.expire_idle(raw.timestamp_us,c.timeout_us));PacketRow row;row.number=c.count;row.timestamp=raw.timestamp_us;row.caplen=frame.size();row.wirelen=raw.wire_length;row.protocol=protocol_of(summary);row.error=summary.parse_error;row.info=wirescope::packet_info_string(summary);row.link_type=raw.link_type;row.wireless=summary.wireless;row.ether_type=summary.ether_type;auto setip=[&](const std::string&s,const std::string&d,std::uint8_t version){row.src=s;row.dst=d;row.network_source=s;row.network_destination=d;row.network_version=version;};if(summary.ipv4)setip(summary.ipv4->source_address,summary.ipv4->destination_address,4U);if(summary.ipv6)setip(summary.ipv6->source_address,summary.ipv6->destination_address,6U);if(summary.wireless&&summary.wireless->ieee80211){const auto& wireless_frame=*summary.wireless->ieee80211;if(wireless_frame.transmitter)row.src=wirescope::format_mac(*wireless_frame.transmitter);if(wireless_frame.receiver)row.dst=wirescope::format_mac(*wireless_frame.receiver);}
 if(auto tcp=transport_payload(summary,frame,true)){const auto* t=summary.ipv4&&summary.ipv4->transport?std::get_if<wirescope::TcpInfo>(&*summary.ipv4->transport):nullptr; if(!t&&summary.ipv6&&summary.ipv6->transport)t=std::get_if<wirescope::TcpInfo>(&*summary.ipv6->transport);if(t){row.sport=t->source_port;row.dport=t->destination_port;c.reassembler.observe(tcp->src,tcp->dst,*t,tcp->data,raw.timestamp_us);}}
   if(auto udp=transport_payload(summary,frame,false)){const auto* u=summary.ipv4&&summary.ipv4->transport?std::get_if<wirescope::UdpInfo>(&*summary.ipv4->transport):nullptr;if(!u&&summary.ipv6&&summary.ipv6->transport)u=std::get_if<wirescope::UdpInfo>(&*summary.ipv6->transport);if(u){row.sport=u->source_port;row.dport=u->destination_port;if((u->source_port==53||u->destination_port==53||u->source_port==5353||u->destination_port==5353)&&!udp->data.empty()){auto result=wirescope::parse_dns(udp->data);if(result){const std::size_t estimate=estimate_dns_bytes(*result.message);c.dns.push_back({udp->src,udp->dst,*result.message});c.dns_estimated_bytes.push_back(estimate);c.dns_retained_bytes=estimate>std::numeric_limits<std::size_t>::max()-c.dns_retained_bytes?std::numeric_limits<std::size_t>::max():c.dns_retained_bytes+estimate;while(c.dns.size()>max_cli_dns_observations||c.dns_retained_bytes>max_cli_dns_bytes){c.dns.pop_front();c.dns_retained_bytes-=std::min(c.dns_retained_bytes,c.dns_estimated_bytes.front());c.dns_estimated_bytes.pop_front();if(c.dns_evicted!=UINT64_MAX)++c.dns_evicted;}}}}}
  // Only accepted original packets participate. Derived MSDUs are inspectable
  // results, never additional captures or inputs to TCP/DNS accounting.
  row.wireless_fragment=c.wireless_reassembler.observe(c.count,raw,summary);
  c.wire_bytes=raw.wire_length>UINT64_MAX-c.wire_bytes?UINT64_MAX:c.wire_bytes+raw.wire_length;if(c.max_history_packets>0U){c.packets.push_back(row);if(c.packets.size()>c.max_history_packets){c.packets.pop_front();++c.packet_history_evicted;}}else if(c.packet_history_omitted!=UINT64_MAX)++c.packet_history_omitted;if(!c.quiet)print_packet(row,summary);return true;}
std::string json_escape(std::string_view s){std::string r="\"";for(char ch:s){const auto c=static_cast<unsigned char>(ch);switch(c){case '"':r+="\\\"";break;case '\\':r+="\\\\";break;case '\n':r+="\\n";break;case '\r':r+="\\r";break;case '\t':r+="\\t";break;default:if(c<0x20)r+=' ';else r+=static_cast<char>(c);}}r+='"';return r;}
std::string csv_escape(std::string_view s){std::string r="\"";for(char c:s){if(c=='"')r+="\"\"";else r+=c;}r+='"';return r;}
std::string hex_bytes(std::span<const std::uint8_t> bytes){constexpr char digits[]="0123456789abcdef";std::string result;result.reserve(bytes.size()*2U);for(const auto byte:bytes){result+=digits[(byte>>4U)&0x0fU];result+=digits[byte&0x0fU];}return result;}
std::string wireless_encapsulation_name(wirescope::WirelessEncapsulation encapsulation){return encapsulation==wirescope::WirelessEncapsulation::Radiotap?"radiotap":"raw_80211";}
std::string ieee_status_name(wirescope::Ieee80211ParseStatus status){switch(status){case wirescope::Ieee80211ParseStatus::Ok:return "ok";case wirescope::Ieee80211ParseStatus::Truncated:return "truncated";case wirescope::Ieee80211ParseStatus::InvalidFrame:return "invalid_frame";case wirescope::Ieee80211ParseStatus::MalformedInformationElement:return "malformed_information_element";case wirescope::Ieee80211ParseStatus::UnsupportedFrame:return "unsupported_frame";}return "unknown";}
std::string radiotap_status_name(wirescope::RadiotapParseStatus status){switch(status){case wirescope::RadiotapParseStatus::Ok:return "ok";case wirescope::RadiotapParseStatus::Truncated:return "truncated";case wirescope::RadiotapParseStatus::InvalidHeader:return "invalid_header";case wirescope::RadiotapParseStatus::UnsupportedField:return "unsupported_field";}return "unknown";}
void write_optional_mac(std::ostream& output,const std::optional<wirescope::MacAddress>& address){if(address)output<<json_escape(wirescope::format_mac(*address));else output<<"null";}
template <typename T>
void write_optional_number(std::ostream& output, const std::optional<T>& value) {
    if (value) output << +*value;
    else output << "null";
}

void print_wireless_report(const Context& context) {
    const auto& counters = context.wireless_reassembler.counters();
    std::cout << "Wireless MSDU reassembly (derived results; not additional captured packets): "
              << counters.completed << " completed, " << counters.incomplete << " incomplete, "
              << counters.ambiguous << " ambiguous, " << counters.resource_rejected
              << " resource-rejected, " << counters.duplicates << " duplicate fragments; "
              << context.wireless_reassembler.results().size() << " results retained, "
              << counters.results_evicted << " results evicted; "
              << context.wireless_reassembler.buffered_bytes() << " buffered bytes, "
              << context.wireless_reassembler.buffered_fragments() << " buffered fragments.\n";
}

void write_derived_summary(std::ostream& output, const wirescope::PacketSummary& decoded) {
    output << "{\"protocol\":" << json_escape(wirescope::packet_protocol_name(decoded))
           << ",\"info\":" << json_escape(wirescope::packet_info_string(decoded))
           << ",\"parse_error\":" << json_escape(decoded.parse_error)
           << ",\"network_version\":";
    const wirescope::TransportInfo* transport = nullptr;
    std::optional<std::uint8_t> protocol;
    std::string source;
    std::string destination;
    if (decoded.ipv4) {
        output << 4;
        source = decoded.ipv4->source_address;
        destination = decoded.ipv4->destination_address;
        protocol = decoded.ipv4->protocol;
        if (decoded.ipv4->transport) transport = &*decoded.ipv4->transport;
    } else if (decoded.ipv6) {
        output << 6;
        source = decoded.ipv6->source_address;
        destination = decoded.ipv6->destination_address;
        protocol = decoded.ipv6->upper_layer_protocol;
        if (decoded.ipv6->transport) transport = &*decoded.ipv6->transport;
    } else {
        output << "null";
    }
    output << ",\"source\":" << (source.empty() ? "null" : json_escape(source))
           << ",\"destination\":" << (destination.empty() ? "null" : json_escape(destination))
           << ",\"ip_protocol\":";
    write_optional_number(output, protocol);
    std::optional<std::uint16_t> source_port;
    std::optional<std::uint16_t> destination_port;
    if (transport != nullptr) {
        std::visit([&](const auto& info) {
            source_port = info.source_port;
            destination_port = info.destination_port;
        }, *transport);
    }
    output << ",\"source_port\":";
    write_optional_number(output, source_port);
    output << ",\"destination_port\":";
    write_optional_number(output, destination_port);
    output << '}';
}

void write_wireless_reassembly(std::ostream& output, const wirescope::WirelessReassembler& reassembler) {
    const auto& counters = reassembler.counters();
    output << "{\"scope\":\"accepted_original_packets\",\"transport_analysis_included\":false"
           << ",\"summary\":{\"completed\":" << counters.completed
           << ",\"incomplete\":" << counters.incomplete
           << ",\"ambiguous\":" << counters.ambiguous
           << ",\"resource_rejected\":" << counters.resource_rejected
           << ",\"duplicates\":" << counters.duplicates
           << ",\"results_evicted\":" << counters.results_evicted
           << ",\"results_retained\":" << reassembler.results().size()
           << ",\"result_history_complete\":" << (counters.results_evicted == 0U ? "true" : "false")
           << ",\"session_count\":" << reassembler.session_count()
           << ",\"buffered_bytes\":" << reassembler.buffered_bytes()
           << ",\"buffered_fragments\":" << reassembler.buffered_fragments()
           << "},\"results\":[";
    bool first = true;
    for (const auto& result : reassembler.results()) {
        if (!first) output << ',';
        first = false;
        output << "{\"kind\":\"derived_msdu\",\"id\":" << result.id
               << ",\"status\":" << json_escape(wirescope::interpretation_status_name(result.status))
               << ",\"reason\":" << json_escape(result.reason)
               << ",\"first_timestamp_us\":" << result.first_timestamp_us
               << ",\"last_timestamp_us\":" << result.last_timestamp_us
               << ",\"transmitter\":" << json_escape(wirescope::format_mac(result.transmitter))
               << ",\"receiver\":" << json_escape(wirescope::format_mac(result.receiver))
               << ",\"sequence_number\":" << result.sequence_number
               << ",\"qos_tid\":";
        write_optional_number(output, result.qos_tid);
        output << ",\"packet_numbers\":[";
        for (std::size_t index = 0U; index < result.packet_numbers.size(); ++index) {
            if (index != 0U) output << ',';
            output << result.packet_numbers[index];
        }
        output << "],\"fragment_numbers\":[";
        for (std::size_t index = 0U; index < result.fragment_numbers.size(); ++index) {
            if (index != 0U) output << ',';
            output << static_cast<unsigned int>(result.fragment_numbers[index]);
        }
        output << "],\"trigger_packet_number\":";
        write_optional_number(output, result.trigger_packet_number);
        output << ",\"trigger_fragment_number\":";
        write_optional_number(output, result.trigger_fragment_number);
        output << ",\"missing_fragments\":[";
        for (std::size_t index = 0U; index < result.missing_fragments.size(); ++index) {
            if (index != 0U) output << ',';
            output << static_cast<unsigned int>(result.missing_fragments[index]);
        }
        output << "],\"payload_hex\":" << json_escape(hex_bytes(result.payload))
               << ",\"decoded\":";
        if (result.decoded) write_derived_summary(output, *result.decoded);
        else output << "null";
        output << '}';
    }
    output << "]}";
}

void print_records(const std::string& section,const std::vector<wirescope::DnsRecord>&rs){if(rs.empty())return;std::cout<<"  "<<section<<":\n";for(const auto&r:rs)std::cout<<"    "<<r.name<<"  "<<wirescope::dns_type_name(r.type)<<"  ttl="<<r.ttl<<"  "<<r.value<<'\n';}
std::vector<StreamAnalysis> analyze_streams(const Context& c){std::vector<StreamAnalysis> out;const auto& ss=c.reassembler.streams();for(std::size_t i=0;i<ss.size();++i){const auto&s=ss[i];StreamAnalysis a;a.index=i+1;a.src=s.source;a.dst=s.destination;a.http=wirescope::parse_http_stream(s.payload);a.tls=wirescope::parse_tls_client_hello(s.payload);if(!a.http.empty()||a.tls)out.push_back(std::move(a));}return out;}
void print_report(const Context& c,const std::vector<StreamAnalysis>& analysis){
 std::cout<<"\n========================================\nTCP CONNECTIONS ("<<c.tracker.size()<<")\n========================================\n";
 for(const auto&x:c.tracker.connections())std::cout<<'#'<<x.id<<"  "<<wirescope::endpoint_string(x.a)<<" <-> "<<wirescope::endpoint_string(x.b)<<"  "<<wirescope::tcp_state_name(x.state_a)<<'/'<<wirescope::tcp_state_name(x.state_b)<<"  packets="<<x.packets<<" bytes="<<x.bytes<<(x.expired?"  [expired]":"")<<'\n';
 std::cout<<"\n========================================\nREASSEMBLED TCP STREAMS ("<<c.reassembler.streams().size()<<")\n========================================\n";
 for(std::size_t i=0;i<c.reassembler.streams().size();++i){const auto&s=c.reassembler.streams()[i];std::cout<<"#"<<i+1<<" "<<wirescope::endpoint_string(s.source)<<" -> "<<wirescope::endpoint_string(s.destination)<<" payload="<<s.payload.size()<<"B segments="<<s.segments<<" out-of-order="<<s.out_of_order_segments<<" retransmitted-bytes="<<s.retransmitted_bytes<<" pending="<<s.pending_bytes<<" dropped="<<s.dropped_bytes<<'\n';}
 for(const auto&a:analysis){if(!a.http.empty()){std::cout<<"\n[HTTP] stream #"<<a.index<<" "<<wirescope::endpoint_string(a.src)<<" -> "<<wirescope::endpoint_string(a.dst)<<'\n';for(const auto&m:a.http){std::cout<<"  "<<(m.request?m.method+" "+m.target:"HTTP "+std::to_string(m.status)+" "+m.reason)<<"  "<<m.version<<"  body="<<m.body_bytes<<"B"<<(m.chunked?" chunked":"")<<(m.complete?" complete":" incomplete")<<(m.malformed?" malformed":"")<<'\n';for(const auto&h:m.headers)std::cout<<"    "<<h.first<<": "<<h.second<<'\n';}}
 if(a.tls){std::cout<<"\n[TLS] ClientHello stream #"<<a.index<<" "<<wirescope::endpoint_string(a.src)<<" -> "<<wirescope::endpoint_string(a.dst)<<'\n';std::cout<<"  Legacy version: "<<a.tls->legacy_version<<"\n  SNI: "<<(a.tls->server_name.empty()?"(not provided)":a.tls->server_name)<<'\n';if(!a.tls->supported_versions.empty()){std::cout<<"  Supported versions:";for(auto&v:a.tls->supported_versions)std::cout<<' '<<v;std::cout<<'\n';}if(!a.tls->alpn_protocols.empty()){std::cout<<"  ALPN:";for(auto&v:a.tls->alpn_protocols)std::cout<<' '<<v;std::cout<<'\n';}std::cout<<"  Cipher suites:";for(auto v:a.tls->cipher_suites)std::cout<<' '<<wirescope::tls_cipher_name(v);std::cout<<'\n';}}
 std::cout<<"\n========================================\nDNS / mDNS MESSAGES ("<<c.dns.size()<<")\n========================================\n";
 for(const auto&d:c.dns){const auto&m=d.message;std::cout<<"ID="<<m.id<<' '<<(m.response?"response":"query")<<' '<<wirescope::endpoint_string(d.src)<<" -> "<<wirescope::endpoint_string(d.dst);if(m.response)std::cout<<" rcode="<<wirescope::dns_rcode_name(m.rcode);std::cout<<'\n';for(const auto&q:m.questions)std::cout<<"  Q "<<q.name<<' '<<wirescope::dns_type_name(q.type)<<'\n';print_records("Answers",m.answers);print_records("Authority",m.authorities);print_records("Additional",m.additional);}
 std::cout<<"\nPackets processed: "<<c.count<<'\n';
}
void export_json(const std::string& path, const Context& c,
                 const std::vector<StreamAnalysis>& analysis) {
    std::ofstream f(path);
    if (!f) throw std::runtime_error("cannot write JSON report: " + path);
    const auto write_records = [&](const std::vector<wirescope::DnsRecord>& records) {
        f << '[';
        for (std::size_t i = 0; i < records.size(); ++i) {
            const auto& r = records[i];
            if (i) f << ',';
            f << "{\"name\":" << json_escape(r.name)
              << ",\"type\":" << r.type
              << ",\"type_name\":" << json_escape(wirescope::dns_type_name(r.type))
              << ",\"ttl\":" << r.ttl
              << ",\"value\":" << json_escape(r.value) << '}';
        }
        f << ']';
    };

    f << "{\n  \"capture_summary\": {\"packets_analyzed\":" << c.count
      << ",\"wire_bytes_analyzed\":" << c.wire_bytes
      << ",\"packet_summaries_retained\":" << c.packets.size()
      << ",\"packet_summaries_evicted\":" << c.packet_history_evicted
      << ",\"packet_summaries_not_retained\":" << c.packet_history_omitted
      << ",\"packet_history_complete\":"
      << (c.packet_history_evicted == 0U && c.packet_history_omitted == 0U
            ? "true" : "false")
      << ",\"dns_observations_retained\":" << c.dns.size()
      << ",\"dns_estimated_bytes_retained\":" << c.dns_retained_bytes
      << ",\"dns_history_complete\":" << (c.dns_evicted == 0U ? "true" : "false")
      << ",\"dns_observations_evicted\":" << c.dns_evicted
      << ",\"tcp_connection_history_evicted\":" << c.tracker.history_evicted_count()
      << ",\"tcp_stream_history_evicted\":" << c.reassembler.history_evicted_count()
      << ",\"tcp_active_flows_not_tracked\":" << c.tracker.active_limit_rejected_count()
      << ",\"live_capture\":" << (c.live_capture ? "true" : "false")
      << ",\"kernel_socket_statistics_available\":"
      << (c.capture_statistics.kernel_socket_statistics_available ? "true" : "false")
      << ",\"kernel_socket_packets\":" << c.capture_statistics.kernel_socket_packets
      << ",\"kernel_socket_drops\":" << c.capture_statistics.kernel_socket_drops
      << "},\n  \"packets\": [\n";
    for (std::size_t i = 0; i < c.packets.size(); ++i) {
        const auto& p = c.packets[i];
        f << "    {\"number\":" << p.number
          << ",\"timestamp_us\":" << p.timestamp
          << ",\"captured_length\":" << p.caplen
          << ",\"wire_length\":" << p.wirelen
          << ",\"source\":" << json_escape(p.src)
          << ",\"destination\":" << json_escape(p.dst)
          << ",\"protocol\":" << json_escape(p.protocol)
          << ",\"info\":" << json_escape(p.info)
          << ",\"source_port\":" << p.sport
          << ",\"destination_port\":" << p.dport
          << ",\"parse_error\":" << json_escape(p.error)
          << ",\"network_layer\":{";
        if (p.network_version) f << "\"version\":" << static_cast<unsigned int>(*p.network_version);
        else f << "\"version\":null";
        f << ",\"source\":" << (p.network_source.empty() ? "null" : json_escape(p.network_source))
          << ",\"destination\":" << (p.network_destination.empty() ? "null" : json_escape(p.network_destination))
          << ",\"ether_type\":";
        if (p.ether_type != 0U) f << p.ether_type; else f << "null";
        f << '}';
        if (const auto* pcap = std::get_if<wirescope::PcapLinkType>(&p.link_type.framing)) {
            f << ",\"link_type\":{\"namespace\":\"pcap\",\"value\":" << pcap->value << '}';
        } else {
            f << ",\"link_type\":{\"namespace\":\"linux_hardware\",\"value\":"
              << std::get<wirescope::LinuxHardwareType>(p.link_type.framing).value
              << ",\"packet_protocol\":" << p.link_type.linux_protocol.value << '}';
        }
        f << ",\"wireless\":";
        if (!p.wireless) {
            f << "null";
        } else {
            const auto& wireless = *p.wireless;
            f << "{\"encapsulation\":" << json_escape(wireless_encapsulation_name(wireless.encapsulation))
              << ",\"interpretation\":" << json_escape(wirescope::interpretation_status_name(wireless.interpretation))
              << ",\"interpretation_reason\":" << json_escape(wireless.interpretation_reason)
              << ",\"data_padding\":" << (wireless.data_padding ? "true" : "false")
              << ",\"frame_offset\":";
            if (wireless.ieee80211) f << wireless.frame_offset; else f << "null";
            f << ",\"body_offset\":";
            write_optional_number(f, wireless.body_offset);
            f << ",\"body_end\":";
            if (wireless.ieee80211) f << wireless.body_end; else f << "null";
            f << ",\"body_complete\":" << (wireless.body_complete ? "true" : "false")
              << ",\"evidence_eligible\":" << (wireless.evidence_eligible ? "true" : "false")
              << ",\"network_payload_offset\":";
            write_optional_number(f, wireless.network_payload_offset);
            f << ",\"fcs_presence\":" << json_escape(wirescope::fcs_presence_name(wireless.fcs_presence))
              << ",\"fcs_validation\":" << json_escape(wirescope::fcs_validation_name(wireless.fcs_validation))
              << ",\"fcs_source\":" << json_escape(wireless.fcs_source)
              << ",\"captured_fcs_bytes\":" << wireless.captured_fcs_bytes;
            if (wireless.radiotap) {
                f << ",\"radiotap\":{\"status\":"
                  << json_escape(radiotap_status_name(wireless.radiotap->status))
                  << ",\"header_length\":" << wireless.radiotap->length
                  << ",\"payload_offset\":" << wireless.radiotap->payload_offset << '}';
            } else f << ",\"radiotap\":null";
            if (wireless.ieee80211) {
                const auto& frame = *wireless.ieee80211;
                f << ",\"ieee80211\":{\"status\":" << json_escape(ieee_status_name(frame.status))
                  << ",\"type\":" << static_cast<unsigned int>(frame.type)
                  << ",\"subtype\":" << static_cast<unsigned int>(frame.subtype)
                  << ",\"header_length\":" << frame.header_length
                  << ",\"header_complete\":" << (frame.header_complete ? "true" : "false")
                  << ",\"payload_offset\":";
                if (frame.header_complete) f << frame.payload_offset; else f << "null";
                f << ",\"body_status\":" << json_escape(wirescope::interpretation_status_name(frame.body_status))
                  << ",\"body_reason\":" << json_escape(frame.body_reason)
                  << ",\"protected_frame\":" << (frame.protected_frame ? "true" : "false")
                  << ",\"more_fragments\":" << (frame.more_fragments ? "true" : "false")
                  << ",\"retry\":" << (frame.retry ? "true" : "false")
                  << ",\"amsdu_present\":" << (frame.amsdu_present ? "true" : "false")
                  << ",\"mesh_control_present\":" << (frame.mesh_control_present ? "true" : "false")
                  << ",\"sequence_number\":";
                write_optional_number(f, frame.sequence_number);
                f << ",\"fragment_number\":";
                write_optional_number(f, frame.fragment_number);
                f << ",\"qos_tid\":";
                write_optional_number(f, frame.qos_tid);
                f << ",\"management_status_code\":";
                write_optional_number(f, frame.management_status_code);
                f << ",\"management_reason_code\":";
                write_optional_number(f, frame.management_reason_code);
                f << ",\"authentication_algorithm\":";
                write_optional_number(f, frame.authentication_algorithm);
                f << ",\"authentication_transaction\":";
                write_optional_number(f, frame.authentication_transaction);
                f << ",\"receiver\":";
                write_optional_mac(f, frame.receiver);
                f << ",\"transmitter\":"; write_optional_mac(f, frame.transmitter);
                f << ",\"bssid\":"; write_optional_mac(f, frame.bssid);
                f << ",\"ssid_hex\":";
                if (frame.ssid) f << json_escape(hex_bytes(*frame.ssid)); else f << "null";
                f << '}';
            } else f << ",\"ieee80211\":null";
            f << ",\"channel_frequency_mhz\":";
            if (wireless.channel_frequency_mhz) f << *wireless.channel_frequency_mhz; else f << "null";
            f << ",\"signal_dbm\":";
            if (wireless.signal_dbm) f << static_cast<int>(*wireless.signal_dbm); else f << "null";
            f << '}';
        }
        // This records the outcome at original-packet ingestion. Final outcomes
        // live in wireless_reassembly.results and can outlive packet history.
        f << ",\"wireless_fragment\":";
        if (p.wireless_fragment) {
            f << "{\"reassembly_id\":" << p.wireless_fragment->reassembly_id
              << ",\"status\":" << json_escape(wirescope::interpretation_status_name(p.wireless_fragment->status))
              << ",\"reason\":" << json_escape(p.wireless_fragment->reason) << '}';
        } else f << "null";
        f << '}' << (i + 1 < c.packets.size() ? "," : "") << '\n';
    }

    f << "  ],\n  \"tcp_connections\": [\n";
    for (std::size_t i = 0; i < c.tracker.connections().size(); ++i) {
        const auto& x = c.tracker.connections()[i];
        f << "    {\"id\":" << x.id
          << ",\"endpoint_a\":" << json_escape(wirescope::endpoint_string(x.a))
          << ",\"endpoint_b\":" << json_escape(wirescope::endpoint_string(x.b))
          << ",\"packets\":" << x.packets
          << ",\"bytes\":" << x.bytes
          << ",\"state_a\":" << json_escape(wirescope::tcp_state_name(x.state_a))
          << ",\"state_b\":" << json_escape(wirescope::tcp_state_name(x.state_b))
          << ",\"expired\":" << (x.expired ? "true" : "false") << "}"
          << (i + 1 < c.tracker.connections().size() ? "," : "") << '\n';
    }

    f << "  ],\n  \"tcp_streams\": [\n";
    const auto& streams = c.reassembler.streams();
    for (std::size_t i = 0; i < streams.size(); ++i) {
        const auto& s = streams[i];
        f << "    {\"source\":" << json_escape(wirescope::endpoint_string(s.source))
          << ",\"destination\":" << json_escape(wirescope::endpoint_string(s.destination))
          << ",\"payload_bytes\":" << s.payload.size()
          << ",\"first_seen_us\":" << s.first_seen_us
          << ",\"last_seen_us\":" << s.last_seen_us
          << ",\"segments\":" << s.segments
          << ",\"out_of_order_segments\":" << s.out_of_order_segments
          << ",\"retransmitted_bytes\":" << s.retransmitted_bytes
          << ",\"dropped_bytes\":" << s.dropped_bytes << "}"
          << (i + 1 < streams.size() ? "," : "") << '\n';
    }

    f << "  ],\n  \"dns_messages\": [\n";
    for (std::size_t i = 0; i < c.dns.size(); ++i) {
        const auto& d = c.dns[i];
        f << "    {\"id\":" << d.message.id
          << ",\"response\":" << (d.message.response ? "true" : "false")
          << ",\"source\":" << json_escape(wirescope::endpoint_string(d.src))
          << ",\"destination\":" << json_escape(wirescope::endpoint_string(d.dst))
          << ",\"rcode\":" << json_escape(wirescope::dns_rcode_name(d.message.rcode))
          << ",\"questions\":[";
        for (std::size_t q = 0; q < d.message.questions.size(); ++q) {
            if (q) f << ',';
            const auto& question = d.message.questions[q];
            f << "{\"name\":" << json_escape(question.name)
              << ",\"type\":" << question.type
              << ",\"type_name\":" << json_escape(wirescope::dns_type_name(question.type)) << '}';
        }
        f << "],\"answers\":"; write_records(d.message.answers);
        f << ",\"authorities\":"; write_records(d.message.authorities);
        f << ",\"additional\":"; write_records(d.message.additional);
        f << "}" << (i + 1 < c.dns.size() ? "," : "") << '\n';
    }

    f << "  ],\n  \"application_analysis\": [\n";
    for (std::size_t i = 0; i < analysis.size(); ++i) {
        const auto& a = analysis[i];
        f << "    {\"stream\":" << a.index
          << ",\"source\":" << json_escape(wirescope::endpoint_string(a.src))
          << ",\"destination\":" << json_escape(wirescope::endpoint_string(a.dst))
          << ",\"http_messages\":[";
        for (std::size_t j = 0; j < a.http.size(); ++j) {
            const auto& h = a.http[j];
            if (j) f << ',';
            f << "{\"kind\":" << json_escape(h.request ? "request" : "response")
              << ",\"method\":" << json_escape(h.method)
              << ",\"target\":" << json_escape(h.target)
              << ",\"version\":" << json_escape(h.version)
              << ",\"status\":" << h.status
              << ",\"reason\":" << json_escape(h.reason)
              << ",\"body_bytes\":" << h.body_bytes
              << ",\"chunked\":" << (h.chunked ? "true" : "false")
              << ",\"complete\":" << (h.complete ? "true" : "false")
              << ",\"malformed\":" << (h.malformed ? "true" : "false") << '}';
        }
        f << "],\"tls_client_hello\":";
        if (!a.tls) {
            f << "null";
        } else {
            f << "{\"legacy_version\":" << json_escape(a.tls->legacy_version)
              << ",\"server_name\":" << json_escape(a.tls->server_name)
              << ",\"supported_versions\":[";
            for (std::size_t j = 0; j < a.tls->supported_versions.size(); ++j) {
                if (j) f << ',';
                f << json_escape(a.tls->supported_versions[j]);
            }
            f << "],\"alpn\":[";
            for (std::size_t j = 0; j < a.tls->alpn_protocols.size(); ++j) {
                if (j) f << ',';
                f << json_escape(a.tls->alpn_protocols[j]);
            }
            f << "],\"cipher_suites\":[";
            for (std::size_t j = 0; j < a.tls->cipher_suites.size(); ++j) {
                if (j) f << ',';
                f << a.tls->cipher_suites[j];
            }
            f << "]}";
        }
        f << '}' << (i + 1 < analysis.size() ? "," : "") << '\n';
    }
    f << "  ],\n  \"wireless_reassembly\": ";
    write_wireless_reassembly(f, c.wireless_reassembler);
    f << "\n}\n";
}
constexpr std::array<const char*, 33U> wireless_integrity_csv_columns{
    "wireless_interpretation", "wireless_interpretation_reason", "ieee80211_header_complete",
    "ieee80211_body_status", "ieee80211_body_reason", "sequence_number", "fragment_number",
    "more_fragments", "retry", "protected_frame", "qos_tid", "amsdu_present",
    "mesh_control_present", "data_padding", "wireless_frame_offset", "wireless_body_offset",
    "wireless_body_end", "wireless_body_complete", "wireless_evidence_eligible", "fcs_presence",
    "fcs_validation", "fcs_source", "captured_fcs_bytes", "management_status_code",
    "management_reason_code", "authentication_algorithm", "authentication_transaction",
    "wireless_reassembly_id", "wireless_fragment_status", "wireless_fragment_reason",
    "ieee80211_payload_offset", "ssid_present", "network_payload_offset"
};

std::array<std::string, wireless_integrity_csv_columns.size()>
wireless_integrity_csv_fields(const PacketRow& packet) {
    std::array<std::string, wireless_integrity_csv_columns.size()> fields;
    const auto boolean = [](bool value) { return value ? "true" : "false"; };
    const auto number = [](const auto& value) {
        return value ? std::to_string(*value) : std::string{};
    };
    if (packet.wireless) {
        const auto& wireless = *packet.wireless;
        fields[0U] = wirescope::interpretation_status_name(wireless.interpretation);
        fields[1U] = wireless.interpretation_reason;
        fields[13U] = boolean(wireless.data_padding);
        if (wireless.ieee80211) {
            fields[14U] = std::to_string(wireless.frame_offset);
            fields[16U] = std::to_string(wireless.body_end);
        }
        fields[15U] = number(wireless.body_offset);
        fields[17U] = boolean(wireless.body_complete);
        fields[18U] = boolean(wireless.evidence_eligible);
        fields[19U] = wirescope::fcs_presence_name(wireless.fcs_presence);
        fields[20U] = wirescope::fcs_validation_name(wireless.fcs_validation);
        fields[21U] = wireless.fcs_source;
        fields[22U] = std::to_string(wireless.captured_fcs_bytes);
        fields[32U] = number(wireless.network_payload_offset);
        if (wireless.ieee80211) {
            const auto& frame = *wireless.ieee80211;
            fields[2U] = boolean(frame.header_complete);
            fields[3U] = wirescope::interpretation_status_name(frame.body_status);
            fields[4U] = frame.body_reason;
            fields[5U] = number(frame.sequence_number);
            fields[6U] = number(frame.fragment_number);
            fields[7U] = boolean(frame.more_fragments);
            fields[8U] = boolean(frame.retry);
            fields[9U] = boolean(frame.protected_frame);
            fields[10U] = number(frame.qos_tid);
            fields[11U] = boolean(frame.amsdu_present);
            fields[12U] = boolean(frame.mesh_control_present);
            fields[23U] = number(frame.management_status_code);
            fields[24U] = number(frame.management_reason_code);
            fields[25U] = number(frame.authentication_algorithm);
            fields[26U] = number(frame.authentication_transaction);
            if (frame.header_complete) fields[30U] = std::to_string(frame.payload_offset);
            fields[31U] = boolean(frame.ssid.has_value());
        }
    }
    if (packet.wireless_fragment) {
        fields[27U] = std::to_string(packet.wireless_fragment->reassembly_id);
        fields[28U] = wirescope::interpretation_status_name(packet.wireless_fragment->status);
        fields[29U] = packet.wireless_fragment->reason;
    }
    return fields;
}

void export_csv(const std::string& path, const Context& context) {
    std::ofstream output(path);
    if (!output) throw std::runtime_error("cannot write CSV report: " + path);
    output << "number,timestamp_us,captured_length,wire_length,source,destination,protocol,info,source_port,destination_port,parse_error,network_version,network_source,network_destination,ether_type,link_namespace,link_value,linux_packet_protocol,wireless_encapsulation,radiotap_status,radiotap_header_length,radiotap_payload_offset,ieee80211_status,frame_type,frame_subtype,receiver,transmitter,bssid,ssid_hex,channel_frequency_mhz,signal_dbm";
    for (const auto* column : wireless_integrity_csv_columns) output << ',' << column;
    output << '\n';
    for (const auto& packet : context.packets) {
        std::string link_namespace;
        std::uint32_t link_value{};
        if (const auto* pcap = std::get_if<wirescope::PcapLinkType>(&packet.link_type.framing)) {
            link_namespace = "pcap";
            link_value = pcap->value;
        } else {
            link_namespace = "linux_hardware";
            link_value = std::get<wirescope::LinuxHardwareType>(packet.link_type.framing).value;
        }
        output << packet.number << ',' << packet.timestamp << ',' << packet.caplen << ',' << packet.wirelen
               << ',' << csv_escape(packet.src) << ',' << csv_escape(packet.dst)
               << ',' << csv_escape(packet.protocol) << ',' << csv_escape(packet.info)
               << ',' << packet.sport << ',' << packet.dport << ',' << csv_escape(packet.error) << ',';
        if (packet.network_version) output << static_cast<unsigned int>(*packet.network_version);
        output << ',' << csv_escape(packet.network_source) << ',' << csv_escape(packet.network_destination) << ',';
        if (packet.ether_type != 0U) output << packet.ether_type;
        output << ',' << link_namespace << ',' << link_value;
        output << ',';
        if (std::holds_alternative<wirescope::LinuxHardwareType>(packet.link_type.framing))
            output << packet.link_type.linux_protocol.value;
        output << ',';
        if (packet.wireless) output << wireless_encapsulation_name(packet.wireless->encapsulation);
        output << ',';
        if (packet.wireless && packet.wireless->radiotap)
            output << radiotap_status_name(packet.wireless->radiotap->status);
        output << ',';
        if (packet.wireless && packet.wireless->radiotap)
            output << packet.wireless->radiotap->length;
        output << ',';
        if (packet.wireless && packet.wireless->radiotap)
            output << packet.wireless->radiotap->payload_offset;
        if (packet.wireless && packet.wireless->ieee80211) {
            const auto& frame = *packet.wireless->ieee80211;
            const auto mac_text = [](const std::optional<wirescope::MacAddress>& address) {
                return address ? wirescope::format_mac(*address) : std::string{};
            };
            output << ',' << ieee_status_name(frame.status)
                   << ',' << static_cast<unsigned int>(frame.type)
                   << ',' << static_cast<unsigned int>(frame.subtype)
                   << ',' << csv_escape(mac_text(frame.receiver))
                   << ',' << csv_escape(mac_text(frame.transmitter))
                   << ',' << csv_escape(mac_text(frame.bssid))
                   << ',' << csv_escape(frame.ssid ? hex_bytes(*frame.ssid) : std::string{});
        } else {
            output << ",,,,,,,";
        }
        output << ',';
        if (packet.wireless && packet.wireless->channel_frequency_mhz)
            output << *packet.wireless->channel_frequency_mhz;
        output << ',';
        if (packet.wireless && packet.wireless->signal_dbm)
            output << static_cast<int>(*packet.wireless->signal_dbm);
        for (const auto& field : wireless_integrity_csv_fields(packet))
            output << ',' << csv_escape(field);
        output << '\n';
    }
}
}
int main(int argc,char**argv){Options o;std::string err;if(!parse_args(argc,argv,o,err)){std::cerr<<"Error: "<<err<<"\n\n";usage(argv[0]);return 2;}if(o.help){usage(argv[0]);return 0;}if(o.list_interfaces){for(const auto&i:wirescope::list_interfaces())std::cout<<i<<'\n';return 0;}Context c;c.timeout_us=o.timeout_us;c.quiet=o.quiet;c.max_history_packets=o.max_history_packets;if(!o.filter.empty()) {
#ifdef WIRESCOPE_HAS_LIBPCAP
 if(!c.filter.compile_bpf(o.filter,err)){std::cerr<<"Filter error: "<<err<<'\n';return 2;}
#else
 if(!parse_filter(o.filter,c.filter,err)){std::cerr<<"Filter error: "<<err<<'\n';return 2;}
#endif
 std::cout<<"Filter: "<<o.filter<<"\n";
}
  bool ok = false;
   bool live_mode = o.input.empty();
   c.live_capture = live_mode;
  wirescope::CaptureDiagnostic live_diagnostic;
  if (!live_mode) {
   std::cout << "Offline capture: " << o.input << '\n';
   ok = wirescope::read_pcap_file(o.input, [&](const auto& packet) { return process(c, packet); }, err);
  } else {
   std::cout << "Live capture: interface=" << o.interface_name
             << " promiscuous=" << (o.promiscuous ? "yes" : "no")
             << "\nPress Ctrl+C to stop.\n";
   auto previous = std::signal(SIGINT, on_signal);
    ok = wirescope::capture_live(o.interface_name, o.promiscuous,
        [&](const auto& packet) { return process(c, packet); },
        [] { return stop_requested != 0; }, live_diagnostic, &c.capture_statistics);
   std::signal(SIGINT, previous);
  }
  c.wireless_reassembler.finish();
  print_wireless_report(c);
  if (!ok) {
    if (live_mode) {
     if (c.capture_statistics.kernel_socket_statistics_available)
      std::cerr << "AF_PACKET socket session: " << c.capture_statistics.kernel_socket_packets
                << " packets; " << c.capture_statistics.kernel_socket_drops
                << " socket drops.\n";
     else
      std::cerr << "AF_PACKET socket session: kernel socket statistics unavailable.\n";
     std::cerr << "Capture error: "
              << wirescope::format_capture_diagnostic(
                     live_diagnostic, running_executable_path(argv[0])) << '\n';
    return wirescope::capture_diagnostic_exit_code(live_diagnostic);
   }
   std::cerr << "Capture error: " << err << '\n';
   return 1;
  }
  std::cout << "Capture history: " << c.packets.size() << " packet summaries retained of "
            << c.count << " analyzed; " << c.packet_history_evicted
            << " older summaries evicted, " << c.packet_history_omitted
            << " not retained. TCP: " << c.tracker.active_size() << " active / "
            << c.tracker.size() << " retained connections; "
            << c.tracker.history_evicted_count() << " connection summaries evicted, "
            << c.tracker.active_limit_rejected_count() << " flows not tracked at active cap; "
             << c.dns.size() << " DNS observations retained, " << c.dns_evicted
             << " evicted (estimated " << c.dns_retained_bytes << " bytes).\n";
   if (live_mode) {
    if (c.capture_statistics.kernel_socket_statistics_available)
     std::cout << "AF_PACKET socket session: " << c.capture_statistics.kernel_socket_packets
               << " packets; " << c.capture_statistics.kernel_socket_drops
               << " socket drops (separate from application queue drops and history evictions).\n";
    else
     std::cout << "AF_PACKET socket session: kernel socket statistics unavailable.\n";
   }
  if (live_mode && live_diagnostic.category != wirescope::CaptureErrorCategory::None) {
   std::cerr << "Capture warning: " << wirescope::format_capture_diagnostic(live_diagnostic) << '\n';
  }
   if (c.has_timestamp) {
    (void)c.tracker.expire_idle(c.latest_timestamp, c.timeout_us);
    static_cast<void>(c.reassembler.expire_idle(c.latest_timestamp, c.timeout_us));
  }
  auto analysis = analyze_streams(c);
  print_report(c, analysis);
  try {
   if (!o.json_path.empty()) {
    export_json(o.json_path, c, analysis);
    std::cout << "JSON report: " << o.json_path << '\n';
   }
   if (!o.csv_path.empty()) {
    export_csv(o.csv_path, c);
    std::cout << "CSV report: " << o.csv_path << '\n';
   }
  } catch (const std::exception& exception) {
   std::cerr << exception.what() << '\n';
   return 1;
  }
  return 0;
 }
