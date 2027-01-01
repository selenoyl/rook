//! Tests for the handshakes and the session.

use super::resume::{Answered, Caller, HELLO_LEN, answer};
use super::*;

fn ids() -> (Identity, Identity) {
    (
        Identity::from_secret(&[0xa1; 32]),
        Identity::from_secret(&[0xb2; 32]),
    )
}

/// First contact between two machines: what the initiator has, and the
/// responder.
fn meet(id_i: &Identity, id_r: &Identity, seed: u8) -> (Done, Done) {
    let initiator = Initiator::start(&[seed; 32], None);
    let msg1 = *initiator.msg1();
    let (responder, msg2) = Responder::respond(id_r, &[seed ^ 0xff; 32], &msg1).unwrap();
    let (i, msg3) = initiator.finish(id_i, &msg2).unwrap();
    (i, responder.finish(&msg3).unwrap())
}

/// One call with a saved key: what the caller has, and the callee.
fn call(saved: &SavedKey, seed: u8) -> (resume::Resumed, resume::Resumed) {
    let (caller, hello) = Caller::start(saved, &[seed; 32]);
    let Answered { reply, resumed } = answer(saved, &[seed ^ 0xff; 32], &hello).unwrap();
    (caller.finish(&reply).unwrap(), resumed)
}

/// Say something in one session, and hear it in the other.
fn says(from: &mut Session, to: &mut Session, words: &[u8]) {
    let mut sent = words.to_vec();
    let tag = from.seal(&mut sent).unwrap();
    assert_ne!(sent, words, "it travels encrypted");
    to.open(&mut sent, &tag).unwrap();
    assert_eq!(sent, words);
}

#[test]
fn self_test_passes() {
    assert!(self_test());
}

#[test]
fn first_contact_agrees_on_everything() {
    let (id_i, id_r) = ids();
    let (mut i, mut r) = meet(&id_i, &id_r, 1);
    assert_eq!(i.peer, id_r.public());
    assert_eq!(r.peer, id_i.public());
    assert_eq!(i.code, r.code);
    says(&mut i.session, &mut r.session, b"who goes there");
    says(&mut r.session, &mut i.session, b"a friend");

    // Each saves a key for its own calls, and the other holds it too.
    assert!(i.saved.ours == r.saved.theirs);
    assert!(i.saved.theirs == r.saved.ours);
    assert!(i.saved.ours != i.saved.theirs);

    // Another time everything is different.
    let (again, _) = meet(&id_i, &id_r, 2);
    assert_ne!(again.code, i.code);
    assert!(again.saved.ours != i.saved.ours);
}

#[test]
fn a_pinned_identity_has_to_match() {
    let (id_i, id_r) = ids();
    let expect = Identity::from_secret(&[0xcc; 32]).public();
    let initiator = Initiator::start(&[9; 32], Some(expect));
    let msg1 = *initiator.msg1();
    let (_, msg2) = Responder::respond(&id_r, &[10; 32], &msg1).unwrap();
    assert_eq!(
        initiator.finish(&id_i, &msg2).err(),
        Some(Error::IdentityRejected)
    );
}

#[test]
fn whoever_sits_in_the_middle_shows_in_the_code() {
    let (id_i, id_r) = ids();
    let relay = Identity::from_secret(&[0xee; 32]);
    // The relay runs a handshake of its own with each of them.
    let (left, _) = meet(&id_i, &relay, 3);
    let (_, right) = meet(&relay, &id_r, 4);
    assert_ne!(left.code, right.code);
}

#[test]
fn the_code_cannot_be_steered() {
    let (id_i, id_r) = ids();
    let mut initiator = Initiator::start(&[5; 32], None);
    let msg1 = *initiator.msg1();
    let (responder, msg2) = Responder::respond(&id_r, &[6; 32], &msg1).unwrap();
    let (honest, _) = initiator.finish(&id_i, &msg2).unwrap();
    // The initiator has seen everything there is to see and would like
    // another code. It is too late for that.
    initiator.change_opening();
    let (cheat, msg3) = initiator.finish(&id_i, &msg2).unwrap();
    assert_ne!(cheat.code, honest.code);
    assert_eq!(responder.finish(&msg3).err(), Some(Error::BrokenCommitment));
}

#[test]
fn passing_on_the_commitment_does_not_help_either() {
    let (id_i, id_r) = ids();
    let relay = Identity::from_secret(&[0xee; 32]);
    // The relay answers the one and calls the other, with the same
    // commitment. In the end it learns the opening, and passes that on too.
    let left = Initiator::start(&[5; 32], None);
    let mut right = Initiator::start(&[7; 32], None);
    right.copy_commitment(&left);
    let (_, msg2) = Responder::respond(&relay, &[6; 32], left.msg1()).unwrap();
    let (left, _) = left.finish(&id_i, &msg2).unwrap();
    let (responder, msg2) = Responder::respond(&id_r, &[8; 32], right.msg1()).unwrap();
    let (_, msg3) = right.finish(&relay, &msg2).unwrap();
    let right = responder.finish(&msg3).unwrap();
    assert_ne!(left.code, right.code);
}

#[test]
fn nobody_can_pass_for_somebody_else() {
    let (id_i, id_r) = ids();
    // Someone may know the public identity, as everyone may, and even have
    // stolen the secret of one half. It takes both.
    let stranger = Identity::from_secret(&[0xee; 32]);
    let pretend = |who: &Identity| {
        [(false, false), (true, false), (false, true)].map(|(has_ed, has_mldsa)| {
            let mut liar = who.clone();
            if !has_ed {
                liar.ed_secret = stranger.ed_secret;
            }
            if !has_mldsa {
                liar.mldsa_secret = stranger.mldsa_secret;
            }
            liar
        })
    };
    let initiator = Initiator::start(&[5; 32], None);
    for liar in pretend(&id_r) {
        let (_, msg2) = Responder::respond(&liar, &[6; 32], initiator.msg1()).unwrap();
        let refused = initiator.finish(&id_i, &msg2);
        assert_eq!(refused.err(), Some(Error::BadSignature));
    }
    let (responder, msg2) = Responder::respond(&id_r, &[6; 32], initiator.msg1()).unwrap();
    for liar in pretend(&id_i) {
        let (_, msg3) = initiator.finish(&liar, &msg2).unwrap();
        assert_eq!(responder.finish(&msg3).err(), Some(Error::BadSignature));
    }
}

#[test]
fn a_code_reads_as_six_digits() {
    for (code, text) in [(0, "000 000"), (42, "000 042"), (999_999, "999 999")] {
        assert_eq!(Code(code).to_string(), text);
    }
    let codes: Vec<u32> = (0..2000u32)
        .map(|n| {
            let mut opening = [0; 32];
            opening[..4].copy_from_slice(&n.to_le_bytes());
            code(&[7; 64], &opening).0
        })
        .collect();
    assert!(codes.iter().all(|&code| code < 1_000_000));
    // They use the whole range, evenly enough.
    let low = codes.iter().filter(|&&code| code < 500_000).count();
    assert!(
        (900..1100).contains(&low),
        "{low} of 2000 in the lower half"
    );
}

#[test]
fn a_changed_message_is_refused_and_the_real_one_still_works() {
    let (id_i, id_r) = ids();
    let initiator = Initiator::start(&[11; 32], None);
    let msg1 = *initiator.msg1();

    // Every part of msg1 goes into the keys: the X25519 key, the ML-KEM key
    // and the commitment.
    for at in [0, 32, MSG1_LEN - 1] {
        let mut changed = msg1;
        changed[at] ^= 1;
        if let Ok((_, msg2)) = Responder::respond(&id_r, &[12; 32], &changed) {
            assert_eq!(initiator.finish(&id_i, &msg2).err(), Some(Error::BadTag));
        }
    }

    let (responder, msg2) = Responder::respond(&id_r, &[12; 32], &msg1).unwrap();
    // The X25519 key, the ML-KEM secret, the identity and the tag.
    for at in [0, 40, 32 + MLKEM_CT_LEN, MSG2_LEN - 1] {
        let mut changed = msg2;
        changed[at] ^= 1;
        assert_eq!(initiator.finish(&id_i, &changed).err(), Some(Error::BadTag));
    }

    let (i, msg3) = initiator.finish(&id_i, &msg2).unwrap();
    for at in [0, 32, MSG3_LEN - 1] {
        let mut changed = msg3;
        changed[at] ^= 1;
        assert_eq!(responder.finish(&changed).err(), Some(Error::BadTag));
    }
    assert_eq!(responder.finish(&msg3).unwrap().code, i.code);
}

#[test]
fn a_weak_point_is_refused() {
    // u = 0 has low order: the X25519 secret would be all zeros.
    let (id_i, id_r) = ids();
    let initiator = Initiator::start(&[15; 32], None);
    let mut msg1 = *initiator.msg1();
    let (_, mut msg2) = Responder::respond(&id_r, &[16; 32], &msg1).unwrap();
    msg2[..32].fill(0);
    assert_eq!(initiator.finish(&id_i, &msg2).err(), Some(Error::WeakKey));
    msg1[..32].fill(0);
    let answer = Responder::respond(&id_r, &[16; 32], &msg1);
    assert_eq!(answer.err(), Some(Error::WeakKey));
}

#[test]
fn calls_replace_the_saved_key_every_time() {
    let (id_i, id_r) = ids();
    let (i, r) = meet(&id_i, &id_r, 1);
    let (mut saved, mut before) = (i.saved.ours, vec![i.saved.ours, r.saved.ours]);
    for seed in 1..5 {
        let (mut caller, mut callee) = call(&saved, seed);
        says(&mut caller.session, &mut callee.session, b"are you there");
        says(&mut callee.session, &mut caller.session, b"I am");
        assert!(caller.next == callee.next);
        assert!(!before.contains(&caller.next));
        saved = caller.next;
        before.push(saved);
    }
}

#[test]
fn only_an_ally_gets_an_answer() {
    let (ours, other) = (SavedKey([1; 32]), SavedKey([2; 32]));
    let (_, hello) = Caller::start(&ours, &[0x70; 32]);
    let answer =
        |saved: &SavedKey, hello: &[u8; HELLO_LEN]| answer(saved, &[0x71; 32], hello).err();
    assert_eq!(answer(&ours, &hello), None);
    assert_eq!(answer(&other, &hello), Some(Error::BadTag));
    for at in 0..HELLO_LEN {
        let mut changed = hello;
        changed[at] ^= 1;
        assert_eq!(answer(&ours, &changed), Some(Error::BadTag), "byte {at}");
    }
}

#[test]
fn a_changed_reply_is_refused_and_the_real_one_still_works() {
    let saved = SavedKey([1; 32]);
    let (caller, hello) = Caller::start(&saved, &[0x80; 32]);
    let Answered { reply, resumed } = answer(&saved, &[0x81; 32], &hello).unwrap();
    for at in [0, 31, 32, 47] {
        let mut changed = reply;
        changed[at] ^= 1;
        assert!(caller.finish(&changed).is_err(), "byte {at}");
    }
    // Nor will a reply do that somebody made without the key.
    let impostor = SavedKey([2; 32]);
    let (_, to_them) = Caller::start(&impostor, &[0x80; 32]);
    let theirs = answer(&impostor, &[0x82; 32], &to_them).unwrap();
    assert_eq!(caller.finish(&theirs.reply).err(), Some(Error::BadTag));

    let mut weak = reply;
    weak[..32].fill(0);
    assert_eq!(caller.finish(&weak).err(), Some(Error::WeakKey));
    assert!(caller.finish(&reply).unwrap().next == resumed.next);
}

#[test]
fn courier_gets_keys_of_its_own() {
    let (id_i, id_r) = ids();
    let (i, r) = meet(&id_i, &id_r, 1);
    let (to_r, from_r) = i.session.courier_keys();
    assert_eq!(r.session.courier_keys(), (from_r, to_r));
    assert_ne!(to_r, from_r);

    // What the session seals with its first nonce, Courier's key doesn't
    // open.
    let mut session = i.session;
    let mut sealed = *b"session";
    let tag = session.seal(&mut sealed).unwrap();
    assert!(!crypto::aead_open(&to_r, &[0; 12], &[], &mut sealed, &tag));
}

#[test]
fn a_session_takes_each_message_once_and_in_order() {
    let (id_i, id_r) = ids();
    let (mut i, mut r) = meet(&id_i, &id_r, 1);
    let seal = |session: &mut Session, mut words: [u8; 6]| {
        let tag = session.seal(&mut words).unwrap();
        (words, tag)
    };
    let first = seal(&mut i.session, *b"first.");
    let second = seal(&mut i.session, *b"second");
    let mut open = |(mut words, tag): ([u8; 6], [u8; 16])| {
        let sealed = words;
        let opened = r.session.open(&mut words, &tag);
        // What isn't genuine is left as it was.
        assert!(opened.is_ok() || words == sealed);
        opened.map(|()| words)
    };
    assert_eq!(open(second), Err(Error::BadTag), "out of order");
    let mut changed = first;
    changed.0[3] ^= 0x20;
    assert_eq!(open(changed), Err(Error::BadTag));
    assert_eq!(open(first), Ok(*b"first."));
    assert_eq!(open(first), Err(Error::BadTag), "again");
    assert_eq!(open(second), Ok(*b"second"));
}
