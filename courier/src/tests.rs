//! Tests for Courier, over a pretend link that loses packets, repeats them
//! and mixes them up.

use super::*;

/// Two ends of a connection.
fn pair() -> (Courier, Courier) {
    let (one, two) = ([0x11; 32], [0x22; 32]);
    (Courier::new(one, two), Courier::new(two, one))
}

/// Every packet an end has to send now.
fn packets(end: &mut Courier, now: u64) -> Vec<Vec<u8>> {
    let mut out = [0; MAX_PACKET];
    core::iter::from_fn(|| {
        let length = end.poll_transmit(now, &mut out)?;
        Some(out[..length].to_vec())
    })
    .collect()
}

fn feed(end: &mut Courier, packets: &[Vec<u8>]) {
    for packet in packets {
        end.on_packet(packet).unwrap();
    }
}

/// Every message whose turn it is.
fn received(end: &mut Courier) -> Vec<(u8, Vec<u8>)> {
    core::iter::from_fn(|| end.receive())
        .map(|message| (message.stream, message.bytes().to_vec()))
        .collect()
}

fn messages(stream: u8, all: &[&[u8]]) -> Vec<(u8, Vec<u8>)> {
    all.iter().map(|bytes| (stream, bytes.to_vec())).collect()
}

#[test]
fn messages_arrive_in_order_and_then_it_is_quiet() {
    let (mut a, mut b) = pair();
    for message in [&b"one"[..], b"", b"three"] {
        a.send(0, message).unwrap();
    }
    a.send(3, &[7; MAX_MSG]).unwrap();
    feed(&mut b, &packets(&mut a, 0));
    let mut want = messages(0, &[b"one", b"", b"three"]);
    want.push((3, vec![7; MAX_MSG]));
    assert_eq!(received(&mut b), want);

    // One packet says that all of them arrived, and then there is no more
    // to say, however late it gets.
    let word = packets(&mut b, 0);
    assert_eq!(word.len(), 1);
    feed(&mut a, &word);
    assert!(packets(&mut a, u64::MAX).is_empty());
    assert!(packets(&mut b, u64::MAX).is_empty());
}

#[test]
fn a_lost_message_is_sent_again_and_less_and_less_often() {
    let (mut a, mut b) = pair();
    a.send(0, b"hello").unwrap();
    let mut sent = vec![];
    for now in 0..1000 {
        if !packets(&mut a, now).is_empty() {
            sent.push(now);
        }
    }
    assert_eq!(sent, [0, 20, 60, 140, 300, 460, 620, 780, 940]);
    feed(&mut b, &packets(&mut a, 2000));
    assert_eq!(received(&mut b), messages(0, &[b"hello"]));
}

#[test]
fn packets_may_overtake_each_other() {
    let (mut a, mut b) = pair();
    for message in [b"1st", b"2nd", b"3rd"] {
        a.send(0, message).unwrap();
    }
    let mut mixed = packets(&mut a, 0);
    mixed.reverse();
    feed(&mut b, &mixed);
    assert_eq!(received(&mut b), messages(0, &[b"1st", b"2nd", b"3rd"]));
}

#[test]
fn a_loss_on_one_stream_does_not_hold_up_another() {
    let (mut a, mut b) = pair();
    a.send(0, b"lost").unwrap();
    a.send(1, b"first").unwrap();
    a.send(1, b"second").unwrap();
    let all = packets(&mut a, 0);
    feed(&mut b, &all[1..]);
    assert_eq!(received(&mut b), messages(1, &[b"first", b"second"]));
    feed(&mut b, &all[..1]);
    assert_eq!(received(&mut b), messages(0, &[b"lost"]));
}

#[test]
fn a_repeated_message_is_handed_out_once() {
    let (mut a, mut b) = pair();
    a.send(0, b"once").unwrap();
    feed(&mut b, &packets(&mut a, 0));
    feed(&mut b, &packets(&mut a, 1000));
    assert_eq!(received(&mut b), messages(0, &[b"once"]));
    feed(&mut b, &packets(&mut a, 2000));
    assert!(received(&mut b).is_empty());
    // It is still answered: the first word of it may have been lost.
    packets(&mut b, 0);
    feed(&mut b, &packets(&mut a, 3000));
    feed(&mut a, &packets(&mut b, 0));
    assert!(packets(&mut a, u64::MAX).is_empty());
}

#[test]
fn a_packet_counts_once() {
    let (mut a, mut b) = pair();
    a.send(0, b"recorded").unwrap();
    let all = packets(&mut a, 0);
    feed(&mut b, &all);
    packets(&mut b, 0);
    for packet in &all {
        assert_eq!(b.on_packet(packet), Err(Error::BadPacket));
    }
    assert!(packets(&mut b, u64::MAX).is_empty(), "nobody hears of it");

    // One that somebody held back says nothing new once the message has come
    // in another.
    a.send(0, b"held back").unwrap();
    let held_back = packets(&mut a, 0);
    feed(&mut b, &packets(&mut a, 1000));
    packets(&mut b, 0);
    for packet in &held_back {
        assert_eq!(b.on_packet(packet), Ok(false));
    }
    assert!(packets(&mut b, u64::MAX).is_empty(), "nor of this one");

    // In whatever order they come.
    let mut rng = Rng(0x2468_ACE0_1357_9BDF);
    for _ in 0..100 {
        let mut seen = Seen { next: 0, bits: 0 };
        let (mut before, mut highest) = (vec![], 0u64);
        for _ in 0..1000 {
            highest = highest.max(before.last().copied().unwrap_or(0));
            let number = (highest + 40).saturating_sub(rng.below(300) as u64);
            let (new, newest) = (
                !before.contains(&number),
                before.iter().all(|&b| b < number),
            );
            let known = before.iter().all(|&b| b < number + 128);
            let want = (new && known).then_some(newest);
            assert_eq!(seen.add(number), want, "{number} after {before:?}");
            if want.is_some() {
                before.push(number);
            }
        }
    }
    // There is no number after the last one.
    assert_eq!(Seen { next: 0, bits: 0 }.add(u64::MAX), None);
    let mut seen = Seen { next: 0, bits: 0 };
    let numbers = [7, u64::MAX - 1, u64::MAX - 2, u64::MAX - 1, 7];
    let added = numbers.map(|number| seen.add(number));
    assert_eq!(added, [Some(true), Some(true), Some(false), None, None]);
}

#[test]
fn nothing_is_said_to_have_arrived_that_there_was_no_room_for() {
    let (mut a, mut b) = pair();
    for number in 0..WINDOW as u8 {
        assert_eq!(a.room(), WINDOW - usize::from(number));
        a.send(0, &[number]).unwrap();
    }
    assert_eq!(a.room(), 0);
    assert_eq!(a.send(0, b"more"), Err(Error::WouldBlock));
    // The first one is lost, and the others wait for it: as many as leave
    // room for the next one on every stream.
    feed(&mut b, &packets(&mut a, 0)[1..]);
    assert!(received(&mut b).is_empty());
    feed(&mut a, &packets(&mut b, 0));
    let again = packets(&mut a, 1000);
    assert_eq!(
        again.len(),
        MAX_STREAMS,
        "the lost one, and three without room"
    );
    let mut all = vec![];
    for packet in again {
        feed(&mut b, &[packet]);
        all.extend(received(&mut b).into_iter().map(|(_, bytes)| bytes[0]));
    }
    assert!(all.into_iter().eq(0..WINDOW as u8));
}

#[test]
fn only_the_newest_packet_says_where_the_other_end_is() {
    let (mut a, mut b) = pair();
    let mut next = |message| {
        a.send(0, message).unwrap();
        packets(&mut a, 0).remove(0)
    };
    let (one, two, three) = (next(b"1"), next(b"2"), next(b"3"));
    assert_eq!(b.on_packet(&one), Ok(true));
    assert_eq!(b.on_packet(&three), Ok(true));
    assert_eq!(b.on_packet(&two), Ok(false));
}

#[test]
fn what_the_other_end_did_not_seal_is_refused() {
    let (mut a, mut b) = pair();
    a.send(0, b"to b").unwrap();
    let packet = packets(&mut a, 0).remove(0);
    for at in 0..packet.len() {
        let mut changed = packet.clone();
        changed[at] ^= 1;
        assert_eq!(b.on_packet(&changed), Err(Error::BadPacket), "byte {at}");
    }
    for length in 0..packet.len() {
        assert_eq!(b.on_packet(&packet[..length]), Err(Error::BadPacket));
    }
    // Nor does a packet count that comes back to whoever sent it.
    assert_eq!(a.on_packet(&packet), Err(Error::BadPacket));
    assert!(opens(&[0x11; 32], &packet));
    assert!(!opens(&[0x22; 32], &packet));
    assert!(received(&mut b).is_empty());
    assert!(packets(&mut b, u64::MAX).is_empty(), "b stays silent");
}

#[test]
fn a_frame_is_as_long_as_it_says() {
    let sealed = |number: u64, frame: &[u8]| {
        let (head, mut frame) = (number.to_be_bytes(), frame.to_vec());
        let tag = aead_seal(&[0x11; 32], &nonce(number), &head, &mut frame);
        [&head[..], &frame, &tag].concat()
    };
    let message = [MESSAGE, 0, 0, 0, 0, 0, 3, 0, 7, 8, 9];
    let word = [ARRIVED, 1, 0, 0, 0, 0, 0];
    for frame in [&message[..], &word] {
        let (_, mut b) = pair();
        for length in 0..frame.len() {
            let packet = sealed(length as u64, &frame[..length]);
            assert_eq!(b.on_packet(&packet), Err(Error::BadPacket));
        }
        let longer = sealed(100, &[frame, &[0]].concat());
        assert_eq!(b.on_packet(&longer), Err(Error::BadPacket));
        assert!(b.on_packet(&sealed(101, frame)).is_ok());
    }
}

#[test]
fn what_cannot_be_sent_is_refused() {
    let (mut a, _) = pair();
    assert_eq!(a.send(MAX_STREAMS as u8, b"x"), Err(Error::BadStream));
    assert_eq!(a.send(0, &[0; MAX_MSG + 1]), Err(Error::TooLong));
    a.next_out[0] = u32::MAX;
    assert_eq!(a.send(0, b"x"), Err(Error::Exhausted));
    a.send(1, b"x").unwrap();
    a.next_packet = u64::MAX;
    assert!(packets(&mut a, 0).is_empty(), "a nonce is never used twice");
}

/// Small random numbers, the same ones each time.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

#[test]
fn everything_arrives_over_a_bad_link() {
    const EACH: u32 = 500;
    for seed in 1..=20u64 {
        let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15));
        let (mut a, mut b) = pair();
        // Messages sent and received, on two streams each way.
        let (mut sent, mut got) = ([[0; 2]; 2], [[0; 2]; 2]);
        let mut wire = vec![];
        let mut now = 0;
        while got != [[EACH; 2]; 2] {
            now += 1;
            assert!(now < 100_000, "seed {seed}: it stalled at {got:?}");
            for (end, sent) in [&mut a, &mut b].into_iter().zip(&mut sent) {
                for (stream, sent) in (1..).zip(sent) {
                    while *sent < EACH && end.send(stream, &sent.to_le_bytes()).is_ok() {
                        *sent += 1;
                    }
                }
            }
            // Of ten packets three get lost, and one comes twice.
            for (to, end) in [(1, &mut a), (0, &mut b)] {
                for packet in packets(end, now) {
                    for _ in 0..[0, 0, 0, 1, 1, 1, 1, 1, 1, 2][rng.below(10)] {
                        wire.push((to, packet.clone()));
                    }
                }
            }
            for _ in 0..wire.len().min(6) {
                let (to, packet) = wire.swap_remove(rng.below(wire.len()));
                let _ = [&mut a, &mut b][to].on_packet(&packet);
            }
            for (end, got) in [&mut b, &mut a].into_iter().zip(&mut got) {
                for (stream, bytes) in received(end) {
                    let next = &mut got[usize::from(stream) - 1];
                    assert_eq!(bytes, next.to_le_bytes());
                    *next += 1;
                }
            }
        }
    }
}

// Whatever comes in must not stop it. What is sealed comes from an ally, but
// even an ally may be out of its mind.

#[test]
fn nonsense_from_strangers_does_nothing() {
    let mut rng = Rng(0xA5A5_1234_DEAD_0001);
    let (mut a, mut b) = pair();
    a.send(0, b"still works").unwrap();
    let real = packets(&mut a, 0).remove(0);
    for round in 0..100_000 {
        let mut packet: Vec<u8> = if round % 2 == 0 {
            (0..rng.below(MAX_PACKET + 64))
                .map(|_| rng.next() as u8)
                .collect()
        } else {
            real.clone()
        };
        for _ in 0..1 + rng.below(3) {
            if !packet.is_empty() {
                let at = rng.below(packet.len());
                packet[at] ^= 1 << rng.below(8);
            }
        }
        if packet != real {
            assert_eq!(b.on_packet(&packet), Err(Error::BadPacket));
        }
    }
    assert!(packets(&mut b, u64::MAX).is_empty());
    feed(&mut b, &[real]);
    assert_eq!(received(&mut b), messages(0, &[b"still works"]));
}

#[test]
fn nonsense_from_an_ally_does_no_harm() {
    let mut rng = Rng(0x1357_9BDF_2468_ACE0);
    for _ in 0..200 {
        let (_, mut b) = pair();
        for number in 0..500u64 {
            // Frames that are almost right, sealed as they should be.
            let mut frame: Vec<u8> = match rng.below(3) {
                0 => vec![
                    MESSAGE,
                    rng.below(6) as u8,
                    rng.below(40) as u8,
                    0,
                    0,
                    0,
                    3,
                    0,
                    1,
                    2,
                    3,
                ],
                1 => vec![ARRIVED, rng.below(4) as u8, 0, rng.below(40) as u8, 0, 0, 0],
                _ => (0..rng.below(HEADER + MAX_MSG))
                    .map(|_| rng.next() as u8)
                    .collect(),
            };
            if rng.below(4) == 0 && !frame.is_empty() {
                let at = rng.below(frame.len());
                frame[at] = rng.next() as u8;
            }
            let head = number.to_be_bytes();
            let tag = aead_seal(&[0x11; 32], &nonce(number), &head, &mut frame);
            let _ = b.on_packet(&[&head[..], &frame, &tag].concat());
            if rng.below(8) == 0 {
                received(&mut b);
                let _ = b.send(0, &frame[..frame.len().min(MAX_MSG)]);
                packets(&mut b, number);
            }
        }
    }
}
