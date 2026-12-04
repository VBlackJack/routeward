/*
 * Copyright 2026 Julien Bombled
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

use super::*;
use crate::config::RuleAction;
use std::net::Ipv4Addr;
use std::net::Ipv6Addr;

/// Builds a first IPv4 UDP fragment: 20-byte IP header + 1480 bytes of a 3000-byte datagram.
fn build_ipv4_first_udp_fragment(src_port: u16, dst_port: u16, ident: u16) -> Vec<u8> {
    let mut pkt = vec![0u8; 20 + 1480];
    pkt[0] = 0x45;
    let total_len = pkt.len() as u16;
    pkt[2..4].copy_from_slice(&total_len.to_be_bytes());
    pkt[4..6].copy_from_slice(&ident.to_be_bytes());
    pkt[6..8].copy_from_slice(&0x2000u16.to_be_bytes());
    pkt[8] = 64;
    pkt[9] = IPPROTO_UDP;
    pkt[12..16].copy_from_slice(&[192, 168, 1, 25]);
    pkt[16..20].copy_from_slice(&[93, 184, 215, 14]);
    pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
    pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
    pkt[24..26].copy_from_slice(&3000u16.to_be_bytes());
    pkt
}

#[test]
fn first_ipv4_udp_fragment_is_detected_and_gets_the_kill_switch_decision() {
    let first = build_ipv4_first_udp_fragment(50123, 9999, 0xBEEF);
    // The regular parser rejects it (UDP length exceeds the fragment): this was the leak.
    assert!(parse_ipv4_udp_meta(&first).is_none());

    let meta = parse_udp_fragment_meta(&first).expect("first fragment detected");
    assert_eq!(meta.kind, UdpFragmentKind::First);
    assert_eq!(meta.src_port, 50123);
    assert_eq!(meta.dst_port, 9999);
    assert_eq!(meta.fragment_id, 0xBEEF);

    let proxy = RuleAction::Proxy {
        target_id: "p".to_string(),
    };
    let chain = RuleAction::Chain {
        target_id: "c".to_string(),
    };
    assert_eq!(
        decide_udp_fragment_verdict(&proxy, true),
        UdpFragmentVerdict::Drop
    );
    assert_eq!(
        decide_udp_fragment_verdict(&chain, true),
        UdpFragmentVerdict::Drop
    );
    assert_eq!(
        decide_udp_fragment_verdict(&proxy, false),
        UdpFragmentVerdict::Reinject
    );
    assert_eq!(
        decide_udp_fragment_verdict(&RuleAction::Direct, true),
        UdpFragmentVerdict::Reinject
    );
    assert_eq!(
        decide_udp_fragment_verdict(&RuleAction::Block, false),
        UdpFragmentVerdict::Drop
    );

    // A later fragment of the same datagram has no ports but shares the cached verdict.
    let mut second = first.clone();
    second[6..8].copy_from_slice(&0x00B9u16.to_be_bytes());
    let later = parse_udp_fragment_meta(&second).expect("non-first fragment detected");
    assert_eq!(later.kind, UdpFragmentKind::NonFirst);
    assert_eq!(later.key(), meta.key());

    let nat = TransparentNatTable::new(9999, 10810, 10808, 10809);
    assert!(nat.lookup_udp_fragment_verdict(&later.key()).is_none());
    nat.record_udp_fragment_verdict(meta.key(), UdpFragmentVerdict::Drop);
    assert_eq!(
        nat.lookup_udp_fragment_verdict(&later.key()),
        Some(UdpFragmentVerdict::Drop)
    );
    // A different identification is a different datagram.
    let other = parse_udp_fragment_meta(&build_ipv4_first_udp_fragment(50123, 9999, 0xBEF0))
        .expect("other datagram");
    assert!(nat.lookup_udp_fragment_verdict(&other.key()).is_none());
}

#[test]
fn unfragmented_and_non_udp_packets_are_not_fragments() {
    let whole = build_forged_ipv4_udp_reply(
        Ipv4Addr::new(10, 0, 0, 1),
        1000,
        Ipv4Addr::new(10, 0, 0, 2),
        2000,
        b"x",
    )
    .unwrap();
    assert!(parse_udp_fragment_meta(&whole).is_none());
    let mut tcp_frag = build_ipv4_first_udp_fragment(1, 2, 3);
    tcp_frag[9] = IPPROTO_TCP;
    assert!(parse_udp_fragment_meta(&tcp_frag).is_none());
    assert!(parse_udp_fragment_meta(&[]).is_none());
}

#[test]
fn ipv6_first_and_later_udp_fragments_are_detected() {
    let mut pkt = vec![0u8; 40 + 8 + 8];
    pkt[0] = 0x60;
    pkt[4..6].copy_from_slice(&16u16.to_be_bytes());
    pkt[6] = IPV6_EXT_HEADER_FRAGMENT;
    pkt[7] = 64;
    pkt[8..24].copy_from_slice(&Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1).octets());
    pkt[24..40].copy_from_slice(&Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2).octets());
    pkt[40] = IPPROTO_UDP;
    pkt[42..44].copy_from_slice(&0x0001u16.to_be_bytes()); // offset 0, M=1
    pkt[44..48].copy_from_slice(&0xCAFEBABEu32.to_be_bytes());
    pkt[48..50].copy_from_slice(&40000u16.to_be_bytes());
    pkt[50..52].copy_from_slice(&5000u16.to_be_bytes());
    pkt[52..54].copy_from_slice(&4000u16.to_be_bytes()); // UDP length > fragment
                                                         // The regular IPv6 parser rejects the truncated first fragment.
    assert!(parse_ipv6_udp_meta(&pkt).is_none());

    let first = parse_udp_fragment_meta(&pkt).expect("IPv6 first fragment");
    assert_eq!(first.kind, UdpFragmentKind::First);
    assert_eq!((first.src_port, first.dst_port), (40000, 5000));
    assert_eq!(first.fragment_id, 0xCAFEBABE);

    pkt[42..44].copy_from_slice(&0x00B9u16.to_be_bytes()); // offset 184, M=1
    let later = parse_udp_fragment_meta(&pkt).expect("IPv6 later fragment");
    assert_eq!(later.kind, UdpFragmentKind::NonFirst);
    assert_eq!(later.key(), first.key());

    // Atomic fragment (offset 0, M=0) is left to the regular parser.
    pkt[42..44].copy_from_slice(&0u16.to_be_bytes());
    assert!(parse_udp_fragment_meta(&pkt).is_none());
}

#[test]
fn ipv6_first_fragment_followed_by_extension_header_is_never_reinjected_unevaluated() {
    // IPv6 header, fragment header (next = destination options), destination options
    // (next = UDP), UDP ports.
    let mut pkt = vec![0u8; 40 + 8 + 8 + 8];
    pkt[0] = 0x60;
    pkt[4..6].copy_from_slice(&24u16.to_be_bytes());
    pkt[6] = IPV6_EXT_HEADER_FRAGMENT;
    pkt[7] = 64;
    pkt[8..24].copy_from_slice(&Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1).octets());
    pkt[24..40].copy_from_slice(&Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2).octets());
    pkt[40] = 60;
    pkt[42..44].copy_from_slice(&0x0001u16.to_be_bytes()); // offset 0, M=1
    pkt[44..48].copy_from_slice(&0x0BADF00Du32.to_be_bytes());
    pkt[48] = IPPROTO_UDP; // destination options: next header
    pkt[49] = 0; // 8 bytes long
    pkt[56..58].copy_from_slice(&40000u16.to_be_bytes());
    pkt[58..60].copy_from_slice(&5000u16.to_be_bytes());

    let first = parse_udp_fragment_meta(&pkt).expect("first fragment with extension header");
    assert_eq!(first.kind, UdpFragmentKind::First);
    assert_eq!((first.src_port, first.dst_port), (40000, 5000));

    // Extension header running past the packet: still detected, reported unattributed.
    pkt[49] = 100;
    let unparsed = parse_udp_fragment_meta(&pkt).expect("detected but unparseable");
    assert_eq!(unparsed.kind, UdpFragmentKind::First);
    assert_eq!((unparsed.src_port, unparsed.dst_port), (0, 0));
    assert_eq!(unparsed.fragment_id, 0x0BADF00D);

    // Later fragment of the same datagram shares the key.
    pkt[42..44].copy_from_slice(&0x00B9u16.to_be_bytes());
    let later = parse_udp_fragment_meta(&pkt).expect("later fragment");
    assert_eq!(later.kind, UdpFragmentKind::NonFirst);
    assert_eq!(later.key(), unparsed.key());

    // A non-UDP payload behind the extension header is not a UDP fragment.
    pkt[42..44].copy_from_slice(&0x0001u16.to_be_bytes());
    pkt[49] = 0;
    pkt[48] = IPPROTO_TCP;
    assert!(parse_udp_fragment_meta(&pkt).is_none());
}

#[test]
fn ipv4_first_fragment_payload_offset_follows_the_header_options() {
    // Plain 20-byte header: the payload starts after the 8-byte UDP header.
    let plain = build_ipv4_first_udp_fragment(50123, 53, 0x1111);
    let meta = parse_udp_fragment_meta(&plain).expect("first fragment");
    assert_eq!(meta.udp_payload_offset, Some(20 + UDP_HEADER_LEN));

    // IHL = 6 (4 option bytes): ports and payload both move by the option length.
    let mut with_options = vec![0u8; 24 + 1476];
    with_options[..20].copy_from_slice(&plain[..20]);
    with_options[0] = 0x46;
    with_options[24..28].copy_from_slice(&plain[20..24]);
    let meta = parse_udp_fragment_meta(&with_options).expect("first fragment with options");
    assert_eq!((meta.src_port, meta.dst_port), (50123, 53));
    assert_eq!(meta.udp_payload_offset, Some(24 + UDP_HEADER_LEN));

    // A later fragment has no UDP header, hence no payload offset.
    let mut later = plain.clone();
    later[6..8].copy_from_slice(&0x00B9u16.to_be_bytes());
    let meta = parse_udp_fragment_meta(&later).expect("later fragment");
    assert_eq!(meta.kind, UdpFragmentKind::NonFirst);
    assert_eq!(meta.udp_payload_offset, None);
}

#[test]
fn ipv6_first_fragment_payload_offset_skips_extension_headers() {
    // IPv6 header, fragment header (next = destination options), destination options
    // (next = UDP), UDP header: the payload starts after the three headers.
    let mut pkt = vec![0u8; 40 + 8 + 8 + 8 + 8];
    pkt[0] = 0x60;
    pkt[4..6].copy_from_slice(&32u16.to_be_bytes());
    pkt[6] = IPV6_EXT_HEADER_FRAGMENT;
    pkt[7] = 64;
    pkt[8..24].copy_from_slice(&Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1).octets());
    pkt[24..40].copy_from_slice(&Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2).octets());
    pkt[40] = IPV6_EXT_HEADER_DESTINATION_OPTIONS;
    pkt[42..44].copy_from_slice(&0x0001u16.to_be_bytes()); // offset 0, M=1
    pkt[44..48].copy_from_slice(&0x0BADF00Du32.to_be_bytes());
    pkt[48] = IPPROTO_UDP; // destination options: next header
    pkt[49] = 0; // 8 bytes long
    pkt[56..58].copy_from_slice(&40000u16.to_be_bytes());
    pkt[58..60].copy_from_slice(&53u16.to_be_bytes());

    let meta = parse_udp_fragment_meta(&pkt).expect("first fragment with extension header");
    assert_eq!((meta.src_port, meta.dst_port), (40000, 53));
    assert_eq!(meta.udp_payload_offset, Some(56 + UDP_HEADER_LEN));

    // Without the extra extension header the UDP header follows the fragment header.
    let mut direct = vec![0u8; 40 + 8 + 8];
    direct[..48].copy_from_slice(&pkt[..48]);
    direct[4..6].copy_from_slice(&16u16.to_be_bytes());
    direct[40] = IPPROTO_UDP;
    direct[48..50].copy_from_slice(&40000u16.to_be_bytes());
    direct[50..52].copy_from_slice(&53u16.to_be_bytes());
    let meta = parse_udp_fragment_meta(&direct).expect("first fragment");
    assert_eq!(meta.udp_payload_offset, Some(48 + UDP_HEADER_LEN));
}

#[test]
fn ipv6_first_fragment_with_unresolvable_ports_has_no_payload_offset() {
    let mut pkt = vec![0u8; 40 + 8 + 8 + 8];
    pkt[0] = 0x60;
    pkt[4..6].copy_from_slice(&24u16.to_be_bytes());
    pkt[6] = IPV6_EXT_HEADER_FRAGMENT;
    pkt[7] = 64;
    pkt[40] = IPV6_EXT_HEADER_DESTINATION_OPTIONS;
    pkt[42..44].copy_from_slice(&0x0001u16.to_be_bytes());
    pkt[48] = IPPROTO_UDP;
    pkt[49] = 100; // runs past the packet: the UDP header cannot be located

    let meta = parse_udp_fragment_meta(&pkt).expect("detected but unparseable");
    assert_eq!(meta.kind, UdpFragmentKind::First);
    assert_eq!((meta.src_port, meta.dst_port), (0, 0));
    assert_eq!(meta.udp_payload_offset, None);

    // Located header carrying zero ports: unattributed as well, so no offset.
    pkt[49] = 0;
    let meta = parse_udp_fragment_meta(&pkt).expect("zero ports");
    assert_eq!((meta.src_port, meta.dst_port), (0, 0));
    assert_eq!(meta.udp_payload_offset, None);
}

#[test]
fn later_fragments_are_recognised_without_parsing_a_transport_header() {
    // IPv4 non-first TCP fragment: not UDP, but flagged so it is never parsed as TCP.
    let mut tcp_later = build_ipv4_first_udp_fragment(50123, 9999, 0x1111);
    tcp_later[9] = IPPROTO_TCP;
    assert!(!is_non_first_ip_fragment(&tcp_later));
    tcp_later[6..8].copy_from_slice(&0x00B9u16.to_be_bytes());
    assert!(is_non_first_ip_fragment(&tcp_later));
    assert!(parse_udp_fragment_meta(&tcp_later).is_none());

    // IPv4 non-first UDP fragment is a confirmed UDP fragment.
    let mut udp_later = build_ipv4_first_udp_fragment(50123, 9999, 0x2222);
    udp_later[6..8].copy_from_slice(&0x00B9u16.to_be_bytes());
    assert!(is_non_first_ip_fragment(&udp_later));
    assert!(
        parse_udp_fragment_meta(&udp_later)
            .expect("later fragment")
            .udp_confirmed
    );

    // IPv6 later fragments: UDP is confirmed, a destination-options next header is not.
    let mut pkt = vec![0u8; 40 + 8 + 8];
    pkt[0] = 0x60;
    pkt[4..6].copy_from_slice(&16u16.to_be_bytes());
    pkt[6] = IPV6_EXT_HEADER_FRAGMENT;
    pkt[40] = IPPROTO_UDP;
    pkt[42..44].copy_from_slice(&0x00B9u16.to_be_bytes());
    assert!(is_non_first_ip_fragment(&pkt));
    assert!(
        parse_udp_fragment_meta(&pkt)
            .expect("later fragment")
            .udp_confirmed
    );
    pkt[40] = 60;
    assert!(
        !parse_udp_fragment_meta(&pkt)
            .expect("later fragment")
            .udp_confirmed
    );
    pkt[40] = IPPROTO_TCP;
    assert!(is_non_first_ip_fragment(&pkt));
    assert!(parse_udp_fragment_meta(&pkt).is_none());
    // A first fragment (offset 0) is not a later fragment.
    pkt[42..44].copy_from_slice(&0x0001u16.to_be_bytes());
    assert!(!is_non_first_ip_fragment(&pkt));
    assert!(!is_non_first_ip_fragment(&[]));
}
