#include "wirescope/pcap_io.hpp"
#include <array>
#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <limits>
#include <sstream>
#include <utility>

#ifdef __linux__
#include <arpa/inet.h>
#include <net/if.h>
#include <linux/if_packet.h>
#include <net/ethernet.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/ioctl.h>
#include <unistd.h>
#include <ifaddrs.h>
#endif

namespace wirescope { namespace {
std::uint16_t rd16(const std::uint8_t* p,bool le){return le?std::uint16_t(p[0]|(std::uint16_t(p[1])<<8U)):std::uint16_t((std::uint16_t(p[0])<<8U)|p[1]);}
std::uint32_t rd32(const std::uint8_t* p,bool le){return le?(std::uint32_t(p[0])|(std::uint32_t(p[1])<<8U)|(std::uint32_t(p[2])<<16U)|(std::uint32_t(p[3])<<24U)):(std::uint32_t(p[0])<<24U)|(std::uint32_t(p[1])<<16U)|(std::uint32_t(p[2])<<8U)|p[3];}
#ifdef __linux__
class SocketHandle {
public:
 explicit SocketHandle(int fd) noexcept : fd_(fd) {}
 ~SocketHandle() { if(fd_>=0)close(fd_); }
 SocketHandle(const SocketHandle&)=delete;
 SocketHandle& operator=(const SocketHandle&)=delete;
private:
 int fd_;
};

class PacketStatisticsSnapshot {
public:
 PacketStatisticsSnapshot(int fd, CaptureStatistics* statistics) noexcept
     : fd_(fd), statistics_(statistics) {}
 ~PacketStatisticsSnapshot() {
  if (statistics_ == nullptr) return;
  tpacket_stats snapshot{};
  socklen_t length = static_cast<socklen_t>(sizeof(snapshot));
  if (getsockopt(fd_, SOL_PACKET, PACKET_STATISTICS, &snapshot, &length) == 0 &&
      length >= static_cast<socklen_t>(sizeof(snapshot))) {
   statistics_->kernel_socket_statistics_available = true;
   statistics_->kernel_socket_packets = snapshot.tp_packets;
   statistics_->kernel_socket_drops = snapshot.tp_drops;
  }
 }
 PacketStatisticsSnapshot(const PacketStatisticsSnapshot&) = delete;
 PacketStatisticsSnapshot& operator=(const PacketStatisticsSnapshot&) = delete;
private:
 int fd_;
 CaptureStatistics* statistics_;
};
#endif

void set_diagnostic(CaptureDiagnostic& diagnostic, CaptureErrorCategory category,
                    const std::string& interface_name, std::string message,
                    int system_error = 0, std::string remediation = {}, bool fatal = true) {
 diagnostic.category = category;
 diagnostic.system_error = system_error == 0 ? std::nullopt : std::optional<int>{system_error};
 diagnostic.interface_name = interface_name;
 diagnostic.message = std::move(message);
 diagnostic.remediation = std::move(remediation);
 diagnostic.fatal = fatal;
}

std::string shell_quote(const std::string& value) {
 std::string quoted{"'"};
 for (const char character : value) {
  if (character == '\'') quoted += "'\\''";
  else quoted += character;
 }
 quoted += '\'';
 return quoted;
}
}

std::string format_capture_diagnostic(const CaptureDiagnostic& diagnostic,
                                      const std::string& executable_path) {
 if (diagnostic.category == CaptureErrorCategory::None) return {};
 std::ostringstream output;
 output << diagnostic.message;
 if (!diagnostic.interface_name.empty()) output << " (interface: " << diagnostic.interface_name << ')';
 if (diagnostic.system_error) {
  output << " (errno " << *diagnostic.system_error << ": "
         << std::strerror(*diagnostic.system_error) << ')';
 }
 if (!diagnostic.remediation.empty()) output << "\nRecommended action: " << diagnostic.remediation;
 if (diagnostic.category == CaptureErrorCategory::RawSocketPermissionDenied &&
     !executable_path.empty()) {
  output << "\nTo grant the required capability to this executable, run:\n  sudo setcap cap_net_raw+ep "
         << shell_quote(executable_path)
         << "\nReapply this after replacing or rebuilding the executable. Capability changes are not automatic.";
 }
 return output.str();
}

int capture_diagnostic_exit_code(const CaptureDiagnostic& diagnostic) noexcept {
 if (!diagnostic.fatal) return 0;
 switch (diagnostic.category) {
 case CaptureErrorCategory::RawSocketPermissionDenied:
 case CaptureErrorCategory::InterfacePermissionDenied: return 3;
 case CaptureErrorCategory::InvalidInterface:
 case CaptureErrorCategory::InterfaceUnavailable:
 case CaptureErrorCategory::InterfaceDown: return 4;
 case CaptureErrorCategory::PacketSocketUnsupported: return 5;
 case CaptureErrorCategory::UnsupportedLinkLayer: return 6;
 case CaptureErrorCategory::None: return 0;
 default: return 1;
 }
}

bool read_pcap_file(const std::string& path,const PacketHandler& handler,std::string& error){
 std::ifstream f(path,std::ios::binary);if(!f){error="cannot open PCAP file: "+path;return false;}
 std::array<std::uint8_t,24> g{};if(!f.read(reinterpret_cast<char*>(g.data()),static_cast<std::streamsize>(g.size()))){error="truncated PCAP global header";return false;}
 const std::array<std::uint8_t,4> m{g[0],g[1],g[2],g[3]};bool le=false,nano=false;
 if(m==std::array<std::uint8_t,4>{0xd4,0xc3,0xb2,0xa1})le=true;
 else if(m==std::array<std::uint8_t,4>{0xa1,0xb2,0xc3,0xd4})le=false;
 else if(m==std::array<std::uint8_t,4>{0x4d,0x3c,0xb2,0xa1}){le=true;nano=true;}
 else if(m==std::array<std::uint8_t,4>{0xa1,0xb2,0x3c,0x4d}){le=false;nano=true;}
 else{error="unsupported PCAP magic (PCAPNG is not supported by the built-in reader)";return false;}
 if(rd16(g.data()+4,le)!=2||rd16(g.data()+6,le)!=4){error="unsupported PCAP version";return false;}
 const auto snap=rd32(g.data()+16,le);const auto link=rd32(g.data()+20,le);if(snap==0U||snap>64U*1024U*1024U){error="invalid PCAP snapshot length";return false;}
 std::array<std::uint8_t,16> h{};
 while(true){
   f.read(reinterpret_cast<char*>(h.data()),static_cast<std::streamsize>(h.size()));
   const auto header_bytes=f.gcount();
   if(header_bytes==0&&f.eof())break;
   if(header_bytes!=static_cast<std::streamsize>(h.size())){error="truncated PCAP packet header";return false;}
   const auto sec=rd32(h.data(),le),frac=rd32(h.data()+4,le),incl=rd32(h.data()+8,le),orig=rd32(h.data()+12,le);
   const std::uint32_t fraction_limit=nano?1000000000U:1000000U;
   if(frac>=fraction_limit){error="invalid PCAP timestamp fraction";return false;}
   if(incl>snap||incl>64U*1024U*1024U||orig<incl){error="PCAP packet length exceeds its declared bounds";return false;}
   CapturedPacket p;p.timestamp_us=std::uint64_t(sec)*1000000U+(nano?frac/1000U:frac);p.wire_length=orig;p.link_type=pcap_link_type(link);p.bytes.resize(incl);
   if(incl&&!f.read(reinterpret_cast<char*>(p.bytes.data()),static_cast<std::streamsize>(incl))){error="truncated PCAP packet data";return false;}
   if(!handler(p))return true;
 }
 if(!f.eof()){error="error reading PCAP file";return false;}return true;
}
std::vector<std::string> list_interfaces(){std::vector<std::string> out;
#ifdef __linux__
 ifaddrs* addrs=nullptr;if(getifaddrs(&addrs)==0){for(auto* p=addrs;p;p=p->ifa_next){if(p->ifa_name){std::string n=p->ifa_name;if(std::find(out.begin(),out.end(),n)==out.end())out.push_back(std::move(n));}}freeifaddrs(addrs);}
#endif
 return out;
}
bool capture_live(const std::string& name,bool promiscuous,const PacketHandler& handler,
                  const StopPredicate& should_stop,CaptureDiagnostic& diagnostic,
                  CaptureStatistics* statistics){
 diagnostic = CaptureDiagnostic{};
 if (statistics != nullptr) *statistics = CaptureStatistics{};
#ifdef __linux__
  if (name.size() >= IFNAMSIZ) {
   set_diagnostic(diagnostic, CaptureErrorCategory::InvalidInterface, name,
                  "Network interface name is too long", 0,
                  "Select an existing Linux interface with a valid interface name.");
   return false;
  }
  errno = 0;
 const unsigned idx=if_nametoindex(name.c_str());
 if(idx==0U){
  const int lookup_error = errno;
  set_diagnostic(diagnostic, CaptureErrorCategory::InvalidInterface, name,
                 "Network interface does not exist or is unavailable", lookup_error,
                 "Refresh the interface list and select an existing Linux interface.");
  return false;
 }
 if(idx>static_cast<unsigned>(std::numeric_limits<int>::max())){
  set_diagnostic(diagnostic, CaptureErrorCategory::InvalidInterface, name,
                 "Network interface index is outside the supported range", 0,
                 "Select a valid Linux network interface.");
  return false;
 }

  // Protocol zero leaves reception disabled until the interface-specific bind.
  // Otherwise traffic from any interface can queue during socket setup.
  const int fd=socket(AF_PACKET,SOCK_RAW,0);
 if(fd<0){
  const int socket_error = errno;
  if (socket_error == EPERM || socket_error == EACCES) {
   set_diagnostic(diagnostic, CaptureErrorCategory::RawSocketPermissionDenied, name,
                  "The kernel denied creation of the AF_PACKET raw socket. Live capture requires CAP_NET_RAW in this environment.",
                  socket_error,
                  "Ask an administrator to grant CAP_NET_RAW to the trusted WireScope executable or provide a capture environment that permits raw packet sockets.");
  } else if (socket_error == EAFNOSUPPORT || socket_error == EPROTONOSUPPORT ||
             socket_error == ESOCKTNOSUPPORT) {
   set_diagnostic(diagnostic, CaptureErrorCategory::PacketSocketUnsupported, name,
                  "The environment does not support Linux AF_PACKET raw sockets", socket_error,
                  "Use a Linux environment with AF_PACKET support.");
  } else {
   set_diagnostic(diagnostic, CaptureErrorCategory::SocketCreationFailed, name,
                  "Could not create the AF_PACKET raw socket", socket_error,
                  "Check the Linux kernel, resource limits, and security policy for this environment.");
  }
  return false;
 }
  [[maybe_unused]] const SocketHandle socket_handle(fd);
  [[maybe_unused]] const PacketStatisticsSnapshot statistics_snapshot(fd, statistics);

 ifreq interface_request{};
  std::copy(name.begin(), name.end(), interface_request.ifr_name);
 interface_request.ifr_name[name.size()] = '\0';
 if (ioctl(fd, SIOCGIFFLAGS, &interface_request) < 0) {
  const int flags_error = errno;
  const bool unavailable = flags_error == ENODEV || flags_error == ENXIO;
  const bool permission_denied = flags_error == EPERM || flags_error == EACCES;
  set_diagnostic(diagnostic,
                 unavailable ? CaptureErrorCategory::InterfaceUnavailable
                             : permission_denied ? CaptureErrorCategory::InterfacePermissionDenied
                                                 : CaptureErrorCategory::SocketConfigurationFailed,
                 name,
                 unavailable ? "The network interface became unavailable during capture setup"
                             : permission_denied ? "The kernel denied access to the network interface state"
                                                 : "Could not inspect the network interface state",
                 flags_error,
                 unavailable ? "Refresh the interface list and choose an available interface."
                             : permission_denied ? "Check the environment's network security policy and interface permissions."
                                                 : "Check that the Linux packet socket and interface are available.");
  return false;
 }
 if ((interface_request.ifr_flags & IFF_UP) == 0) {
  set_diagnostic(diagnostic, CaptureErrorCategory::InterfaceDown, name,
                 "The network interface is administratively down", 0,
                 "Bring the interface up using your system's network-management tools, then retry capture.");
  return false;
 }

 timeval timeout{0,250000};
 if(setsockopt(fd,SOL_SOCKET,SO_RCVTIMEO,&timeout,sizeof(timeout))<0){
  const int option_error = errno;
  set_diagnostic(diagnostic, CaptureErrorCategory::SocketConfigurationFailed, name,
                 "Could not configure the raw socket receive timeout", option_error,
                 "Check kernel support and socket configuration for this interface.");
  return false;
 }

 sockaddr_ll addr{};
 addr.sll_family=AF_PACKET;
 addr.sll_protocol=htons(ETH_P_ALL);
 addr.sll_ifindex=static_cast<int>(idx);
 if(bind(fd,reinterpret_cast<sockaddr*>(&addr),sizeof(addr))<0){
  const int bind_error = errno;
  const auto category = bind_error == ENETDOWN ? CaptureErrorCategory::InterfaceDown
      : (bind_error == ENODEV || bind_error == ENXIO) ? CaptureErrorCategory::InterfaceUnavailable
      : (bind_error == EPERM || bind_error == EACCES) ? CaptureErrorCategory::InterfacePermissionDenied
      : CaptureErrorCategory::SocketBindingFailed;
  set_diagnostic(diagnostic, category, name,
                 category == CaptureErrorCategory::InterfaceDown
                     ? "The network interface is down and the raw socket could not bind"
                     : category == CaptureErrorCategory::InterfaceUnavailable
                         ? "The network interface became unavailable before the raw socket could bind"
                         : category == CaptureErrorCategory::InterfacePermissionDenied
                             ? "The kernel denied binding the raw socket to this interface"
                             : "Could not bind the raw socket to the network interface",
                 bind_error,
                 category == CaptureErrorCategory::InterfaceDown ||
                         category == CaptureErrorCategory::InterfaceUnavailable
                     ? "Check the interface state and refresh the interface list before retrying."
                     : category == CaptureErrorCategory::InterfacePermissionDenied
                         ? "Check the environment's network security policy and interface permissions."
                         : "Check that the interface is available and supported by this Linux environment.");
  return false;
 }

 packet_mreq mr{};
 if(promiscuous){
  mr.mr_ifindex=static_cast<int>(idx);
   mr.mr_type=PACKET_MR_PROMISC;
   if(setsockopt(fd,SOL_PACKET,PACKET_ADD_MEMBERSHIP,&mr,sizeof(mr))<0){
    const int membership_error = errno;
    set_diagnostic(diagnostic,
                   membership_error == EPERM || membership_error == EACCES
                       ? CaptureErrorCategory::InterfacePermissionDenied
                       : CaptureErrorCategory::SocketConfigurationFailed,
                   name, "Could not enable promiscuous capture mode", membership_error,
                   "Retry without promiscuous mode, or check the interface and environment security policy.");
    return false;
   }
 }

 std::vector<std::uint8_t> buf(262144);
 while(!should_stop()){
  sockaddr_ll packet_address{};
  socklen_t address_length=static_cast<socklen_t>(sizeof(packet_address));
   const auto n=recvfrom(fd,buf.data(),buf.size(),MSG_TRUNC,
                         reinterpret_cast<sockaddr*>(&packet_address),&address_length);
  if(n<0){
   const int receive_error=errno;
   if(receive_error==EAGAIN||receive_error==EWOULDBLOCK||receive_error==EINTR)continue;
    const bool unavailable = receive_error == ENODEV || receive_error == ENXIO;
    const bool down = receive_error == ENETDOWN;
    const bool terminated = receive_error == EBADF || receive_error == ENOTSOCK;
    set_diagnostic(diagnostic,
                   down ? CaptureErrorCategory::InterfaceDown
                        : unavailable ? CaptureErrorCategory::InterfaceUnavailable
                        : terminated ? CaptureErrorCategory::SocketTerminated
                                     : CaptureErrorCategory::ReceiveFailed,
                   name,
                   down ? "The network interface went down during capture"
                        : unavailable ? "The network interface became unavailable during capture"
                        : terminated ? "The packet socket terminated unexpectedly during capture"
                                     : "Receiving packets from the raw socket failed",
                   receive_error,
                   down || unavailable ? "Check the interface state and restart capture when it is available."
                       : terminated ? "Restart live capture; the packet socket is no longer usable."
                                    : "Check kernel and network security logs, then retry capture.");
    return false;
   }
   if (n == 0) {
    set_diagnostic(diagnostic, CaptureErrorCategory::SocketTerminated, name,
                   "The packet socket returned end-of-stream unexpectedly", 0,
                   "Restart live capture; the packet socket is no longer receiving packets.");
    return false;
   }
   if(address_length!=static_cast<socklen_t>(sizeof(sockaddr_ll))||packet_address.sll_family!=AF_PACKET){
    set_diagnostic(diagnostic, CaptureErrorCategory::ReceiveFailed, name,
                   "Raw packet receive returned invalid Linux link metadata", 0,
                   "Restart capture and check the Linux packet socket implementation.");
    return false;
   }
   if (packet_address.sll_ifindex != static_cast<int>(idx)) {
    set_diagnostic(diagnostic, CaptureErrorCategory::ReceiveFailed, name,
                   "Raw packet receive returned an unexpected interface index " +
                       std::to_string(packet_address.sll_ifindex), 0,
                   "Restart capture; packets must come from the selected network interface.");
    return false;
   }
   const auto received_length=static_cast<std::uintmax_t>(n);
   if(received_length>static_cast<std::uintmax_t>(std::numeric_limits<std::uint32_t>::max())){
    set_diagnostic(diagnostic, CaptureErrorCategory::ReceiveFailed, name,
                   "Raw packet wire length exceeds the supported range", 0,
                   "Report the oversized packet-socket result and retry with a supported environment.");
    return false;
   }

  const auto captured_length=static_cast<std::size_t>(
      std::min(received_length,static_cast<std::uintmax_t>(buf.size())));
  CapturedPacket p;
  const auto now=std::chrono::system_clock::now().time_since_epoch();
  p.timestamp_us=static_cast<std::uint64_t>(
      std::chrono::duration_cast<std::chrono::microseconds>(now).count());
  p.wire_length=static_cast<std::uint32_t>(received_length);
   p.link_type=linux_link_type(packet_address.sll_hatype,ntohs(packet_address.sll_protocol));
  const auto end=buf.begin()+static_cast<std::vector<std::uint8_t>::difference_type>(captured_length);
   p.bytes.assign(buf.begin(),end);
   const auto hardware_type = packet_address.sll_hatype;
   const bool supported_hardware = hardware_type == linux_ethernet_hardware_type.value ||
       hardware_type == linux_ieee80211_hardware_type.value ||
       hardware_type == linux_ieee80211_radiotap_hardware_type.value;
   if (!supported_hardware && diagnostic.category == CaptureErrorCategory::None) {
    set_diagnostic(diagnostic, CaptureErrorCategory::UnsupportedLinkLayer, name,
                   "The interface reported unsupported Linux hardware type " +
                       std::to_string(hardware_type) + "; packet bytes are retained without decoding",
                   0, "Use an interface reporting Ethernet, raw 802.11, or Radiotap framing.", false);
   }
   if(!handler(p))break;
 }

 if(promiscuous) { (void)setsockopt(fd,SOL_PACKET,PACKET_DROP_MEMBERSHIP,&mr,sizeof(mr)); }
 return true;
#else
 (void)promiscuous;(void)handler;(void)should_stop;
 set_diagnostic(diagnostic, CaptureErrorCategory::PacketSocketUnsupported, name,
                "Live packet capture is supported on Linux only", 0,
                "Use offline PCAP analysis on this platform or run WireScope on Linux.");
 return false;
#endif
}
}
