#include "wirescope/tcp_reassembler.hpp"
#include "wirescope/tcp_tracker.hpp"
#include <array>
#include <cassert>
#include <cstdint>
#include <iostream>
using namespace wirescope;
int main(){PacketSummary p;p.captured_length=60;Ipv4Info ip;ip.source_address="192.0.2.1";ip.destination_address="192.0.2.2";TcpInfo t;t.source_port=12345;t.destination_port=80;t.sequence_number=100;t.flags=0x02;ip.transport=TransportInfo{t};p.ipv4=ip;TcpConnectionTracker tracker;tracker.observe(p,1000);assert(tracker.size()==1);assert(tracker.connections()[0].syn==1);assert(tracker.expire_idle(2000,500)==1);assert(tracker.active_size()==0);
 TcpStreamReassembler r;Endpoint a{"192.0.2.1",12345},b{"192.0.2.2",80};TcpInfo x;x.sequence_number=100;x.flags=0x02;r.observe(a,b,x,{},1000U);x.flags=0x18;x.sequence_number=104;std::array<std::uint8_t,2> tail{'d','e'};r.observe(a,b,x,tail,3000U);x.sequence_number=101;std::array<std::uint8_t,3> head{'a','b','c'};r.observe(a,b,x,head,2000U);assert(r.streams().size()==1);const auto& bytes=r.streams()[0].payload;assert(bytes.size()==5);assert(bytes[0]=='a'&&bytes[1]=='b'&&bytes[2]=='c'&&bytes[3]=='d'&&bytes[4]=='e');assert(r.streams()[0].first_seen_us==1000U);assert(r.streams()[0].last_seen_us==3000U);
 TcpStreamReassembler wrap;TcpInfo syn;syn.sequence_number=0xfffffffeU;syn.flags=0x02;wrap.observe(a,b,syn,{});
 TcpInfo segment;segment.sequence_number=2;segment.flags=0x18;std::array<std::uint8_t,2> end{'d','e'};wrap.observe(a,b,segment,end);
 segment.sequence_number=0xffffffffU;std::array<std::uint8_t,3> begin{'a','b','c'};wrap.observe(a,b,segment,begin);
  const auto& wb=wrap.streams()[0].payload;assert(wb.size()==5&&wb[0]=='a'&&wb[1]=='b'&&wb[2]=='c'&&wb[3]=='d'&&wb[4]=='e');
  TcpConnectionTracker bounded_tracker;bounded_tracker.set_history_limits(2U,3U);PacketSummary next=p;auto next_ip=*next.ipv4;next_ip.source_address="192.0.2.3";next.ipv4=next_ip;bounded_tracker.observe(p,2000U);bounded_tracker.observe(next,3000U);PacketSummary third=next;auto third_ip=*third.ipv4;third_ip.source_address="192.0.2.4";third.ipv4=third_ip;bounded_tracker.observe(third,4000U);assert(bounded_tracker.active_size()==2U);assert(bounded_tracker.size()==2U);assert(bounded_tracker.history_evicted_count()==1U);
  TcpConnectionTracker active_limit;active_limit.set_history_limits(10U,1U);active_limit.observe(p,1000U);active_limit.observe(next,2000U);assert(active_limit.active_size()==1U);assert(active_limit.size()==1U);assert(active_limit.active_limit_rejected_count()==1U);
  TcpStreamReassembler bounded_streams;bounded_streams.set_history_limits(1U,5U);bounded_streams.observe(a,b,x,head,1000U);Endpoint c{"192.0.2.3",12345};bounded_streams.observe(c,b,x,tail,2000U);assert(bounded_streams.streams().size()==1U);assert(bounded_streams.retained_payload_bytes()<=5U);assert(bounded_streams.expire_idle(10'000U,1U)==1U);
  std::cout<<"TCP tests passed\n";}
