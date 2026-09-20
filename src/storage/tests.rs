//! Storage unit tests.

#[cfg(test)]
mod tests {
    use crate::storage::MimirStorage;

    fn temp_storage() -> (MimirStorage, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let storage = MimirStorage::new(dir.path().to_string_lossy().into_owned()).unwrap();
        (storage, dir)
    }

    fn fake_pubkey(fill: u8) -> Vec<u8> {
        vec![fill; 32]
    }

    // ── Account ──────────────────────────────────────────────────────────────

    #[test]
    fn account_create_and_get() {
        let (s, _d) = temp_storage();
        assert!(s.get_account(1).is_none());
        let acc = s.create_account(1, vec![1; 32], fake_pubkey(0xAA), 42).unwrap();
        assert_eq!(acc.client_id, 42);
        let acc2 = s.get_account(1).unwrap();
        assert_eq!(acc2.pubkey, fake_pubkey(0xAA));
        assert_eq!(acc2.client_id, 42);
    }

    #[test]
    fn account_update_name_and_info() {
        let (s, _d) = temp_storage();
        s.create_account(1, vec![1; 32], fake_pubkey(0xBB), 0).unwrap();
        s.update_account_name(1, "Alice".into()).unwrap();
        s.update_account_info(1, "Hello!".into()).unwrap();
        let acc = s.get_account(1).unwrap();
        assert_eq!(acc.name, "Alice");
        assert_eq!(acc.info, "Hello!");
        assert!(acc.updated_at > 0);
    }

    // ── Contacts ─────────────────────────────────────────────────────────────

    #[test]
    fn contact_add_and_get() {
        let (s, _d) = temp_storage();
        let id = s.add_contact(fake_pubkey(0x01), "Bob".into()).unwrap();
        assert!(id > 0);
        let c = s.get_contact(id).unwrap();
        assert_eq!(c.name, "Bob");
        assert_eq!(c.pubkey, fake_pubkey(0x01));
    }

    #[test]
    fn contact_add_duplicate_returns_same_id() {
        let (s, _d) = temp_storage();
        let id1 = s.add_contact(fake_pubkey(0x02), "Carol".into()).unwrap();
        let id2 = s.add_contact(fake_pubkey(0x02), "Carol2".into()).unwrap();
        assert_eq!(id1, id2);
    }

    #[test]
    fn contact_flags() {
        let (s, _d) = temp_storage();
        assert_eq!(s.get_contact_flags(fake_pubkey(0x03)), 0); // stranger
        s.add_contact(fake_pubkey(0x03), "Dave".into()).unwrap();
        assert_eq!(s.get_contact_flags(fake_pubkey(0x03)), 1); // contact
    }

    #[test]
    fn contact_mute() {
        let (s, _d) = temp_storage();
        let id = s.add_contact(fake_pubkey(0x04), "Eve".into()).unwrap();
        assert!(!s.is_contact_muted(id));
        s.set_contact_muted(id, true).unwrap();
        assert!(s.is_contact_muted(id));
    }

    #[test]
    fn contact_remove_deletes_messages() {
        let (s, _d) = temp_storage();
        let pk = fake_pubkey(0x05);
        let id = s.add_contact(pk.clone(), "Frank".into()).unwrap();
        s.add_message(pk.clone(), 100, 0, true, true, 1000, 0, 0, b"hello".to_vec()).unwrap();
        assert_eq!(s.get_messages(id, 0, 10).len(), 1);
        s.remove_contact(id).unwrap();
        assert!(s.get_contact(id).is_none());
        assert_eq!(s.get_messages(id, 0, 10).len(), 0);
    }

    // ── Messages ─────────────────────────────────────────────────────────────

    #[test]
    fn message_add_and_read_status() {
        let (s, _d) = temp_storage();
        let pk = fake_pubkey(0x10);
        let msg_id = s.add_message(pk.clone(), 200, 0, true, true, 5000, 0, 0, b"hi".to_vec()).unwrap();
        let contact_id = s.get_contact_id(pk);
        assert_eq!(s.get_unread_count(contact_id), 1);
        s.set_message_read(contact_id, msg_id, true).unwrap();
        assert_eq!(s.get_unread_count(contact_id), 0);
    }

    #[test]
    fn message_delivery_tracking() {
        let (s, _d) = temp_storage();
        let pk = fake_pubkey(0x11);
        s.add_message(pk.clone(), 300, 0, false, false, 6000, 0, 0, b"sent".to_vec()).unwrap();
        let unsent = s.get_unsent_messages(pk.clone());
        assert_eq!(unsent, vec![300]);
        s.set_message_delivered(pk.clone(), 300, true).unwrap();
        assert!(s.get_unsent_messages(pk).is_empty());
    }

    #[test]
    fn guid_generation() {
        let (s, _d) = temp_storage();
        let g1 = s.generate_guid(100, b"data1".to_vec());
        let g2 = s.generate_guid(100, b"data2".to_vec());
        let g3 = s.generate_guid(100, b"data1".to_vec());
        assert_ne!(g1, g2);
        assert_eq!(g1, g3); // Deterministic
    }

    // ── Group chats ──────────────────────────────────────────────────────────

    #[test]
    fn group_chat_create_and_get() {
        let (s, _d) = temp_storage();
        s.save_group_chat(
            1001, "Test Group".into(), "A test".into(), None,
            fake_pubkey(0x20), fake_pubkey(0x21), vec![0x30; 32],
            0,
        ).unwrap();
        let chat = s.get_group_chat(1001).unwrap();
        assert_eq!(chat.name, "Test Group");
        assert_eq!(chat.description, "A test");
        assert_eq!(chat.shared_key, vec![0x30; 32]);
    }

    #[test]
    fn group_chat_delete() {
        let (s, _d) = temp_storage();
        s.save_group_chat(
            2001, "Del Group".into(), "".into(), None,
            fake_pubkey(0x40), fake_pubkey(0x41), vec![0x50; 32],
            0,
        ).unwrap();
        s.delete_group_chat(2001).unwrap();
        assert!(s.get_group_chat(2001).is_none());
    }

    #[test]
    fn group_chat_read_only() {
        let (s, _d) = temp_storage();
        s.save_group_chat(
            3001, "RO Group".into(), "".into(), None,
            fake_pubkey(0x60), fake_pubkey(0x61), vec![0x70; 32],
            0,
        ).unwrap();
        s.set_group_chat_read_only(3001, true).unwrap();
        assert!(s.get_group_chat(3001).unwrap().read_only);
    }

    // ── Group messages ───────────────────────────────────────────────────────

    #[test]
    fn group_message_add_and_dedup() {
        let (s, _d) = temp_storage();
        s.save_group_chat(
            4001, "Msg Group".into(), "".into(), None,
            fake_pubkey(0x80), fake_pubkey(0x81), vec![0x90; 32],
            0,
        ).unwrap();
        s.add_group_message(
            4001, 1, 500, fake_pubkey(0x82), &[], 7000, 0, false, b"hello group".to_vec(), 0, false,
        ).unwrap();
        assert!(s.check_group_message_exists(4001, 500));
        assert!(!s.check_group_message_exists(4001, 501));
    }

    #[test]
    fn group_unread_count() {
        let (s, _d) = temp_storage();
        s.save_group_chat(
            5001, "Unread Group".into(), "".into(), None,
            fake_pubkey(0xA0), fake_pubkey(0xA1), vec![0xB0; 32],
            0,
        ).unwrap();
        let id = s.add_group_message(
            5001, 1, 600, fake_pubkey(0xA2), &[], 8000, 0, false, b"msg1".to_vec(), 0, false,
        ).unwrap();
        assert_eq!(s.get_group_chat(5001).unwrap().unread_count, 1);
        s.set_group_message_read(5001, id, true).unwrap();
        assert_eq!(s.get_group_chat(5001).unwrap().unread_count, 0);
    }

    // ── Group members ────────────────────────────────────────────────────────

    #[test]
    fn member_add_and_soft_delete() {
        let (s, _d) = temp_storage();
        s.save_group_chat(
            6001, "Member Group".into(), "".into(), None,
            fake_pubkey(0xC0), fake_pubkey(0xC1), vec![0xD0; 32],
            0,
        ).unwrap();
        s.update_member_info(6001, fake_pubkey(0xC2), Some("Alice".into()), None, None).unwrap();
        assert_eq!(s.get_member_count(6001), 1);
        s.delete_member(6001, fake_pubkey(0xC2)).unwrap();
        assert_eq!(s.get_member_count(6001), 0); // gone members excluded
    }

    /// Presence for a member we have not met yet must still stick. A joiner is
    /// announced and reported online before their member-info push creates the
    /// local row, so a bare UPDATE silently dropped the flag until the next
    /// subscribe resynced the member list.
    #[test]
    fn member_online_before_row_exists() {
        let (s, _d) = temp_storage();
        s.save_group_chat(
            6002, "Presence Group".into(), "".into(), None,
            fake_pubkey(0xC0), fake_pubkey(0xC1), vec![0xD0; 32],
            0,
        ).unwrap();

        // Online arrives first — nothing has created this member locally yet.
        s.update_member_online(6002, fake_pubkey(0xC3), true, 1234).unwrap();
        let m = s.get_member_info(6002, fake_pubkey(0xC3)).unwrap();
        assert!(m.online);
        assert_eq!(m.last_seen, 1234);

        // The member-info push then fills in the profile without clearing it.
        s.update_member_info(6002, fake_pubkey(0xC3), Some("Bob".into()), None, None).unwrap();
        let m = s.get_member_info(6002, fake_pubkey(0xC3)).unwrap();
        assert_eq!(m.nickname, "Bob");
        assert!(m.online);
        assert_eq!(s.get_member_count(6002), 1, "upsert must not duplicate the row");

        // And going offline still updates in place.
        s.update_member_online(6002, fake_pubkey(0xC3), false, 5678).unwrap();
        let m = s.get_member_info(6002, fake_pubkey(0xC3)).unwrap();
        assert!(!m.online);
        assert_eq!(m.last_seen, 5678);
        assert_eq!(m.nickname, "Bob");
    }

    /// Leaving and rejoining must put the member back in the list. The leave
    /// soft-deletes the row, and the rejoin announcement is the only signal
    /// that they are back — without reinstating, `gone` survived until the
    /// next full member sync and the member stayed invisible.
    #[test]
    fn member_rejoin_clears_soft_delete() {
        let (s, _d) = temp_storage();
        s.save_group_chat(
            6003, "Rejoin Group".into(), "".into(), None,
            fake_pubkey(0xC0), fake_pubkey(0xC1), vec![0xD0; 32],
            0,
        ).unwrap();

        s.update_member_info(6003, fake_pubkey(0xC4), Some("Carol".into()), None, None).unwrap();
        assert_eq!(s.get_member_count(6003), 1);

        s.delete_member(6003, fake_pubkey(0xC4)).unwrap();
        assert_eq!(s.get_member_count(6003), 0);

        s.reinstate_member(6003, fake_pubkey(0xC4)).unwrap();
        assert_eq!(s.get_member_count(6003), 1, "rejoin must undo the soft delete");
        let m = s.get_member_info(6003, fake_pubkey(0xC4)).unwrap();
        assert!(!m.gone);
        assert!(!m.banned);
        assert_eq!(m.nickname, "Carol", "the profile we already had must survive");
    }

    /// A member announced before we have ever seen them is created outright.
    #[test]
    fn reinstate_creates_unknown_member() {
        let (s, _d) = temp_storage();
        s.save_group_chat(
            6004, "Fresh Group".into(), "".into(), None,
            fake_pubkey(0xC0), fake_pubkey(0xC1), vec![0xD0; 32],
            0,
        ).unwrap();
        s.reinstate_member(6004, fake_pubkey(0xC5)).unwrap();
        assert_eq!(s.get_member_count(6004), 1);
        assert!(s.get_member_info(6004, fake_pubkey(0xC5)).is_some());
    }

    // ── Invites ──────────────────────────────────────────────────────────────

    #[test]
    fn invite_save_and_list() {
        let (s, _d) = temp_storage();
        s.save_group_invite(
            7001, 1, fake_pubkey(0xD0), 9000, "Invite Chat".into(),
            "desc".into(), None, vec![0xE0; 64], fake_pubkey(0xD1), 0,
        ).unwrap();
        let invites = s.get_pending_invites();
        assert_eq!(invites.len(), 1);
        assert_eq!(invites[0].chat_name, "Invite Chat");
        assert_eq!(invites[0].mediator_pubkey, fake_pubkey(0xD1));
    }

    // ── Contact requests ─────────────────────────────────────────────────────

    #[test]
    fn contact_request_accept() {
        let (s, _d) = temp_storage();
        let req_id = s.add_contact_request(
            fake_pubkey(0xE0), "Hi!".into(), "Charlie".into(), "bio".into(), None,
        ).unwrap();
        let reqs = s.get_contact_requests();
        assert_eq!(reqs.len(), 1);
        let contact_id = s.accept_contact_request(req_id).unwrap();
        assert!(contact_id > 0);
        assert!(s.get_contact_requests().is_empty());
        let c = s.get_contact(contact_id).unwrap();
        assert_eq!(c.name, "Charlie");
    }

    // ── Drafts ───────────────────────────────────────────────────────────────

    #[test]
    fn draft_save_get_delete() {
        let (s, _d) = temp_storage();
        s.save_draft(0, 1, Some("draft text".into()), None, 0).unwrap();
        let d = s.get_draft(0, 1).unwrap();
        assert_eq!(d.text.as_deref(), Some("draft text"));
        s.delete_draft(0, 1).unwrap();
        assert!(s.get_draft(0, 1).is_none());
    }

    // ── Known mediators ──────────────────────────────────────────────────────

    #[test]
    fn known_mediators() {
        let (s, _d) = temp_storage();
        s.save_group_chat(
            8001, "G1".into(), "".into(), None,
            fake_pubkey(0xF0), fake_pubkey(0xF1), vec![0; 32],
            0,
        ).unwrap();
        s.save_group_chat(
            8002, "G2".into(), "".into(), None,
            fake_pubkey(0xF0), fake_pubkey(0xF2), vec![0; 32], // same mediator
            0,
        ).unwrap();
        let meds = s.get_known_mediators();
        assert_eq!(meds.len(), 1); // deduplicated
    }

    #[test]
    fn backup_to_produces_atomic_snapshot_readable_as_fresh_storage() {
        let src_dir = tempfile::tempdir().unwrap();
        let src = MimirStorage::new(src_dir.path().to_string_lossy().into_owned()).unwrap();
        let pk = fake_pubkey(0xAB);
        let cid = src.add_contact(pk.clone(), "Alice".into()).unwrap();
        let guid = src.generate_guid(100, b"hi".to_vec());
        src.add_message(pk.clone(), guid, 0, false, true, 100, 0, 0, b"hi".to_vec()).unwrap();

        // VACUUM INTO a file in a different directory (so it's not under the
        // active DB's dir and doesn't inherit WAL state).
        let dst_dir = tempfile::tempdir().unwrap();
        let snapshot = dst_dir.path().join("snapshot.db");
        src.backup_to(snapshot.to_string_lossy().into_owned()).unwrap();
        assert!(snapshot.exists());

        // Source continues to be writable after backup (doesn't lock permanently).
        src.add_contact(fake_pubkey(0xBB), "Bob".into()).unwrap();

        // Rename snapshot.db → mimir.db so MimirStorage::new picks it up.
        let opened_dir = tempfile::tempdir().unwrap();
        std::fs::copy(&snapshot, opened_dir.path().join("mimir.db")).unwrap();
        let restored = MimirStorage::new(opened_dir.path().to_string_lossy().into_owned()).unwrap();
        let c = restored.get_contact(cid).expect("contact missing in snapshot");
        assert_eq!(c.name, "Alice");
        let m = restored.get_message_by_guid(guid).expect("message missing in snapshot");
        assert_eq!(m.data.as_deref(), Some(&b"hi"[..]));
    }

    #[test]
    fn checkpoint_flushes_wal_so_db_copy_is_complete() {
        use std::fs;
        let src_dir = tempfile::tempdir().unwrap();
        let src = MimirStorage::new(src_dir.path().to_string_lossy().into_owned()).unwrap();

        // Write data — before checkpoint this lives (mostly) in the -wal file.
        let pk = fake_pubkey(0x99);
        let cid = src.add_contact(pk.clone(), "Before".into()).unwrap();
        src.checkpoint().unwrap();

        // Copy only the main .db file (not -wal / -shm) to a fresh directory,
        // simulating what the Android backup code does.
        let dst_dir = tempfile::tempdir().unwrap();
        fs::copy(
            src_dir.path().join("mimir.db"),
            dst_dir.path().join("mimir.db"),
        ).unwrap();

        // Open the copy; the contact must be there.
        let copy = MimirStorage::new(dst_dir.path().to_string_lossy().into_owned()).unwrap();
        let found = copy.get_contact(cid).expect("contact missing after copy");
        assert_eq!(found.name, "Before");
    }

    #[test]
    fn get_all_file_items_unions_p2p_and_group_and_sorts_newest_first() {
        let (s, _d) = temp_storage();
        let pk = fake_pubkey(0x70);
        let contact_id = s.add_contact(pk.clone(), "P".into()).unwrap();

        // P2P image.
        let img = br#"{"name":"a.jpg","originalName":"vacation.jpg","size":1000,"mimeType":"image/jpeg"}"#;
        s.add_message(pk.clone(), s.generate_guid(1, img.to_vec()), 0, false, true, 100, 0, 1, img.to_vec()).unwrap();
        // P2P file.
        let doc = br#"{"name":"b.bin","originalName":"notes.pdf","size":4096,"mimeType":"application/pdf"}"#;
        s.add_message(pk.clone(), s.generate_guid(2, doc.to_vec()), 0, false, true, 200, 0, 3, doc.to_vec()).unwrap();
        // Plain text (should be ignored).
        s.add_message(pk.clone(), s.generate_guid(3, b"text".to_vec()), 0, false, true, 300, 0, 0, b"text".to_vec()).unwrap();

        // Group chat file.
        let chat_id = 8100i64;
        s.save_group_chat(
            chat_id, "G".into(), "".into(), None,
            fake_pubkey(0xE0), fake_pubkey(0xE1), vec![0; 32],
            0,
        ).unwrap();
        let author = fake_pubkey(0xA1);
        s.update_member_info(chat_id, author.clone(), Some("A".into()), None, None).unwrap();
        let gfile = br#"{"name":"c.bin","originalName":"log.txt","size":256,"mimeType":"text/plain"}"#;
        s.add_group_message(chat_id, 10, s.generate_guid(4, gfile.to_vec()),
            author.clone(), &[], 250, 3, false, gfile.to_vec(), 0, true).unwrap();

        let items = s.get_all_file_items();
        assert_eq!(items.len(), 3);
        // Sorted newest first (send_time DESC): 300 not present (text), so order is 250, 200, 100.
        assert_eq!(items[0].send_time, 250);
        assert_eq!(items[0].original_name, "log.txt");
        assert_eq!(items[0].chat_id, chat_id);
        assert_eq!(items[0].contact_id, 0);

        assert_eq!(items[1].send_time, 200);
        assert_eq!(items[1].original_name, "notes.pdf");
        assert_eq!(items[1].contact_id, contact_id);
        assert!(!items[1].is_image);

        assert_eq!(items[2].send_time, 100);
        assert_eq!(items[2].original_name, "vacation.jpg");
        assert!(items[2].is_image);
    }

    #[test]
    fn online_member_count_ignores_banned_and_gone() {
        let (s, _d) = temp_storage();
        let chat_id = 5555i64;
        s.save_group_chat(
            chat_id, "G".into(), "".into(), None,
            fake_pubkey(0xE0), fake_pubkey(0xE1), vec![0; 32],
            0,
        ).unwrap();
        let alice = fake_pubkey(0x01);
        let bob = fake_pubkey(0x02);
        let carol = fake_pubkey(0x03);
        s.update_member_info(chat_id, alice.clone(), Some("A".into()), None, None).unwrap();
        s.update_member_info(chat_id, bob.clone(), Some("B".into()), None, None).unwrap();
        s.update_member_info(chat_id, carol.clone(), Some("C".into()), None, None).unwrap();
        s.update_member_online(chat_id, alice.clone(), true, 10).unwrap();
        s.update_member_online(chat_id, bob.clone(), true, 20).unwrap();
        // carol offline

        assert_eq!(s.get_online_member_count(chat_id), 2);
        assert!(s.is_member_online(chat_id, alice.clone()));
        assert!(!s.is_member_online(chat_id, carol.clone()));
    }

    #[test]
    fn first_unread_group_message_id_skips_system_and_reactions() {
        let (s, _d) = temp_storage();
        let chat_id = 6001i64;
        s.save_group_chat(
            chat_id, "G".into(), "".into(), None,
            fake_pubkey(0xC0), fake_pubkey(0xC1), vec![0; 32],
            0,
        ).unwrap();
        let author = fake_pubkey(0xAA);
        s.update_member_info(chat_id, author.clone(), Some("A".into()), None, None).unwrap();

        // System message (should be skipped).
        s.add_group_message(chat_id, 10, s.generate_guid(1, b"sys".to_vec()),
            author.clone(), &[], 1, 1000, true, b"sys".to_vec(), 0, false).unwrap();
        // Normal unread.
        let normal_id = s.add_group_message(chat_id, 11, s.generate_guid(2, b"hello".to_vec()),
            author.clone(), &[], 2, 0, false, b"hello".to_vec(), 0, false).unwrap();
        // Reaction (should be skipped).
        s.add_group_message(chat_id, 12, s.generate_guid(3, br#"{"emoji":"x"}"#.to_vec()),
            author.clone(), &[], 3, 10, false, br#"{"emoji":"x"}"#.to_vec(), 0, false).unwrap();

        assert_eq!(s.get_first_unread_group_message_id(chat_id), Some(normal_id));

        // After marking read, no more unread.
        s.set_group_message_read(chat_id, normal_id, true).unwrap();
        assert_eq!(s.get_first_unread_group_message_id(chat_id), None);
    }

    #[test]
    fn fix_corrupted_group_messages_strips_wire_framing() {
        let (s, _d) = temp_storage();
        let chat_id = 7200i64;
        s.save_group_chat(
            chat_id, "G".into(), "".into(), None,
            fake_pubkey(0xE0), fake_pubkey(0xE1), vec![0; 32],
            0,
        ).unwrap();
        let author = fake_pubkey(0xA1);
        s.update_member_info(chat_id, author.clone(), Some("A".into()), None, None).unwrap();

        // Row 1: already-clean JSON (should be left alone)
        let clean = br#"{"name":"a.jpg","originalName":"pic.jpg","size":100}"#;
        s.add_group_message(chat_id, 1, s.generate_guid(1, clean.to_vec()),
            author.clone(), &[], 1, 1, false, clean.to_vec(), 0, true).unwrap();

        // Row 2: legacy wire format [jsonSize(u32 BE)][JSON][fileBytes]
        let inner = br#"{"originalName":"doc.pdf","size":9}"#; // note: no "name" field
        let mut wire: Vec<u8> = Vec::new();
        wire.extend_from_slice(&(inner.len() as u32).to_be_bytes());
        wire.extend_from_slice(inner);
        wire.extend_from_slice(b"FILEBYTES");
        s.add_group_message(chat_id, 2, s.generate_guid(2, wire.clone()),
            author.clone(), &[], 2, 3, false, wire, 0, true).unwrap();

        // Row 3: total garbage
        let garbage = vec![0xFF, 0xFE, 0xFD, 0x00];
        s.add_group_message(chat_id, 3, s.generate_guid(3, garbage.clone()),
            author.clone(), &[], 3, 1, false, garbage, 0, true).unwrap();

        let stats = s.fix_corrupted_group_messages();
        assert_eq!(stats.scanned, 3);
        assert_eq!(stats.fixed, 2); // rows 2 and 3

        // Row 1 blob unchanged.
        let msgs = s.get_group_messages(chat_id, 0, 10);
        let row1 = msgs.iter().find(|m| m.msg_id == 1).unwrap();
        assert_eq!(row1.data.as_deref().unwrap(), &clean[..]);

        // Row 2 is now the inner JSON (with `name` default added).
        let row2 = msgs.iter().find(|m| m.msg_id == 2).unwrap();
        let row2_data = row2.data.as_deref().unwrap();
        let row2_json: serde_json::Value = serde_json::from_slice(row2_data).unwrap();
        assert_eq!(row2_json.get("originalName").and_then(|v| v.as_str()), Some("doc.pdf"));
        assert_eq!(row2_json.get("name").and_then(|v| v.as_str()), Some(""));

        // Row 3 rewritten to corruption placeholder.
        let row3 = msgs.iter().find(|m| m.msg_id == 3).unwrap();
        let row3_data = row3.data.as_deref().unwrap();
        let row3_json: serde_json::Value = serde_json::from_slice(row3_data).unwrap();
        assert_eq!(row3_json.get("text").and_then(|v| v.as_str()), Some("<Message data corrupted>"));
    }

    #[test]
    fn blocked_contact_flags_returns_negative() {
        let (s, _d) = temp_storage();
        let pk = fake_pubkey(0x80);
        // Pre-block: stranger
        assert_eq!(s.get_contact_flags(pk.clone()), 0);
        // Add as contact
        s.add_contact(pk.clone(), "Alice".into()).unwrap();
        assert_eq!(s.get_contact_flags(pk.clone()), 1);
        // Block — overrides contact
        s.block_contact(pk.clone()).unwrap();
        assert!(s.is_contact_blocked(pk.clone()));
        assert_eq!(s.get_contact_flags(pk.clone()), -1);
        // Blocked list contains it
        let blocked = s.get_blocked_contacts();
        assert_eq!(blocked.len(), 1);
        assert_eq!(blocked[0], pk);
        // Unblock — back to contact
        s.unblock_contact(pk.clone()).unwrap();
        assert!(!s.is_contact_blocked(pk.clone()));
        assert_eq!(s.get_contact_flags(pk.clone()), 1);
    }

    #[test]
    fn block_idempotent() {
        let (s, _d) = temp_storage();
        let pk = fake_pubkey(0x81);
        s.block_contact(pk.clone()).unwrap();
        s.block_contact(pk.clone()).unwrap(); // second call must not error (INSERT OR IGNORE)
        assert_eq!(s.get_blocked_contacts().len(), 1);
    }

    // ── Reactions ────────────────────────────────────────────────────────────

    fn reaction_json(emoji: &str, reply_to: i64) -> Vec<u8> {
        format!("{{\"emoji\":\"{emoji}\",\"replyTo\":{reply_to}}}").into_bytes()
    }

    fn add_reaction(s: &MimirStorage, contact: Vec<u8>, reply_to: i64, emoji: &str, incoming: bool, time: i64) -> i64 {
        let data = reaction_json(emoji, reply_to);
        let guid = s.generate_guid(time, data.clone());
        s.add_message(contact, guid, reply_to, incoming, false, time, 0, 10, data).unwrap();
        guid
    }

    #[test]
    fn reactions_aggregate_latest_per_sender() {
        let (s, _d) = temp_storage();
        let pk = fake_pubkey(0x30);
        let contact_id = s.add_contact(pk.clone(), "P".into()).unwrap();
        let target = 111i64;
        // me reacts ❤, then changes to 🔥
        add_reaction(&s, pk.clone(), target, "\u{2764}", false, 100);
        add_reaction(&s, pk.clone(), target, "\u{1F525}", false, 200);
        // peer reacts ❤
        add_reaction(&s, pk.clone(), target, "\u{2764}", true, 150);

        let reactions = s.get_reactions_for_message(contact_id, target);
        assert_eq!(reactions.len(), 2);
        // 🔥 should be mine (single), ❤ should be peer's (single)
        let fire = reactions.iter().find(|r| r.emoji == "\u{1F525}").unwrap();
        assert_eq!(fire.count, 1);
        assert!(fire.user_reacted);
        let heart = reactions.iter().find(|r| r.emoji == "\u{2764}").unwrap();
        assert_eq!(heart.count, 1);
        assert!(!heart.user_reacted);
    }

    #[test]
    fn reactions_toggle_off_removes() {
        let (s, _d) = temp_storage();
        let pk = fake_pubkey(0x31);
        let contact_id = s.add_contact(pk.clone(), "P".into()).unwrap();
        let target = 222i64;
        add_reaction(&s, pk.clone(), target, "\u{2764}", false, 100);
        add_reaction(&s, pk.clone(), target, "", false, 200); // toggle off

        let reactions = s.get_reactions_for_message(contact_id, target);
        assert!(reactions.is_empty());
        assert!(s.get_user_reaction(contact_id, target).is_none());
    }

    #[test]
    fn reactions_user_reaction_lookup() {
        let (s, _d) = temp_storage();
        let pk = fake_pubkey(0x32);
        let contact_id = s.add_contact(pk.clone(), "P".into()).unwrap();
        let target = 333i64;
        add_reaction(&s, pk.clone(), target, "\u{1F44D}", false, 100);
        assert_eq!(s.get_user_reaction(contact_id, target).as_deref(), Some("\u{1F44D}"));
    }

    #[test]
    fn reactions_unseen_count_targets_outgoing_only() {
        let (s, _d) = temp_storage();
        let pk = fake_pubkey(0x33);
        let contact_id = s.add_contact(pk.clone(), "P".into()).unwrap();
        // my outgoing message
        let my_guid = s.generate_guid(1, b"hi".to_vec());
        s.add_message(pk.clone(), my_guid, 0, false, true, 1, 0, 0, b"hi".to_vec()).unwrap();
        // their incoming message
        let their_guid = s.generate_guid(2, b"hey".to_vec());
        s.add_message(pk.clone(), their_guid, 0, true, true, 2, 0, 0, b"hey".to_vec()).unwrap();

        // reaction from them to my msg (counts)
        add_reaction(&s, pk.clone(), my_guid, "\u{2764}", true, 50);
        // reaction from them to their own msg (does NOT count)
        add_reaction(&s, pk.clone(), their_guid, "\u{2764}", true, 51);
        // my reaction to my msg (does NOT count — self reaction)
        add_reaction(&s, pk.clone(), my_guid, "\u{1F525}", false, 52);

        assert_eq!(s.get_unseen_reactions_count(contact_id), 1);
        let first = s.get_first_unseen_reaction(contact_id).unwrap();
        assert_eq!(first.target_guid, my_guid);
    }

    #[test]
    fn reactions_mark_as_seen() {
        let (s, _d) = temp_storage();
        let pk = fake_pubkey(0x34);
        let contact_id = s.add_contact(pk.clone(), "P".into()).unwrap();
        let my_guid = s.generate_guid(1, b"hi".to_vec());
        s.add_message(pk.clone(), my_guid, 0, false, true, 1, 0, 0, b"hi".to_vec()).unwrap();
        add_reaction(&s, pk.clone(), my_guid, "\u{2764}", true, 50);
        add_reaction(&s, pk.clone(), my_guid, "\u{1F525}", true, 51);

        assert_eq!(s.get_unseen_reactions_count(contact_id), 2);
        let marked = s.mark_reactions_as_seen_for_message(contact_id, my_guid);
        assert_eq!(marked, 2);
        assert_eq!(s.get_unseen_reactions_count(contact_id), 0);
    }

    // ── Clear history ────────────────────────────────────────────────────────

    #[test]
    fn clear_contact_history_returns_attachments_and_wipes() {
        let (s, _d) = temp_storage();
        let pk = fake_pubkey(0x40);
        let contact_id = s.add_contact(pk.clone(), "P".into()).unwrap();
        // plain text
        s.add_message(pk.clone(), s.generate_guid(1, b"hi".to_vec()), 0, false, true, 1, 0, 0, b"hi".to_vec()).unwrap();
        // image
        let img_json = br#"{"name":"pic.jpg","size":42}"#;
        s.add_message(pk.clone(), s.generate_guid(2, img_json.to_vec()), 0, false, true, 2, 0, 1, img_json.to_vec()).unwrap();
        // file
        let file_json = br#"{"name":"doc.pdf","size":9000}"#;
        s.add_message(pk.clone(), s.generate_guid(3, file_json.to_vec()), 0, false, true, 3, 0, 3, file_json.to_vec()).unwrap();

        let files = s.clear_contact_history(contact_id);
        assert_eq!(files.len(), 2);
        assert!(files.contains(&"pic.jpg".to_string()));
        assert!(files.contains(&"doc.pdf".to_string()));
        // All messages gone; contact preserved.
        assert!(s.get_messages(contact_id, 0, 10).is_empty());
        assert!(s.get_contact(contact_id).is_some());
    }

    #[test]
    fn clear_group_chat_history_preserves_sync_state() {
        let (s, _d) = temp_storage();
        let chat_id = 7001i64;
        s.save_group_chat(
            chat_id, "G".into(), "".into(), None,
            fake_pubkey(0xD0), fake_pubkey(0xD1), vec![0; 32],
            0,
        ).unwrap();
        let author = fake_pubkey(0xA1);
        s.update_member_info(chat_id, author.clone(), Some("Alice".into()), None, None).unwrap();

        // Add a text + an attachment message.
        s.add_group_message(chat_id, 50, s.generate_guid(1, b"hi".to_vec()), author.clone(), &[],
            1, 0, false, b"hi".to_vec(), 0, true).unwrap();
        let img = br#"{"name":"g.jpg"}"#;
        s.add_group_message(chat_id, 51, s.generate_guid(2, img.to_vec()), author.clone(), &[],
            2, 1, false, img.to_vec(), 0, true).unwrap();

        let before = s.get_group_chat(chat_id).unwrap();
        let preserved_last_msg = before.last_msg_id;
        assert_eq!(preserved_last_msg, 51);

        let files = s.clear_group_chat_history(chat_id);
        assert_eq!(files, vec!["g.jpg".to_string()]);
        assert!(s.get_group_messages(chat_id, 0, 10).is_empty());

        // Chat record still there; last_msg_id preserved so sync doesn't rewind.
        let after = s.get_group_chat(chat_id).unwrap();
        assert_eq!(after.last_msg_id, preserved_last_msg);
        assert_eq!(after.unread_count, 0);
        assert_eq!(after.last_message_time, 0);
    }

    #[test]
    fn reactions_group_aggregate_and_seen() {
        let (s, _d) = temp_storage();
        let chat_id = 9001i64;
        s.save_group_chat(
            chat_id, "G".into(), "".into(), None,
            fake_pubkey(0xE0), fake_pubkey(0xE1), vec![0; 32],
            0,
        ).unwrap();
        // Register some members so sender_id resolves.
        let alice = fake_pubkey(0xA1);
        let bob = fake_pubkey(0xB2);
        let me = fake_pubkey(0xCC);
        s.update_member_info(chat_id, alice.clone(), Some("Alice".into()), None, None).unwrap();
        s.update_member_info(chat_id, bob.clone(), Some("Bob".into()), None, None).unwrap();
        s.update_member_info(chat_id, me.clone(), Some("Me".into()), None, None).unwrap();

        // My outgoing message in the group.
        let my_guid = s.generate_guid(1, b"hi all".to_vec());
        s.add_group_message(chat_id, 0, my_guid, me.clone(), &me, 1, 0, false, b"hi all".to_vec(), 0, false).unwrap();

        // Alice & Bob each add a reaction.
        let a_data = reaction_json("\u{2764}", my_guid);
        let a_guid = s.generate_guid(10, a_data.clone());
        s.add_group_message(chat_id, 100, a_guid, alice.clone(), &me, 10, 10, false, a_data, my_guid, false).unwrap();
        let b_data = reaction_json("\u{2764}", my_guid);
        let b_guid = s.generate_guid(11, b_data.clone());
        s.add_group_message(chat_id, 101, b_guid, bob.clone(), &me, 11, 10, false, b_data, my_guid, false).unwrap();

        let reactions = s.get_reactions_for_group_message(chat_id, my_guid);
        assert_eq!(reactions.len(), 1);
        assert_eq!(reactions[0].count, 2);
        assert!(!reactions[0].user_reacted);

        // Unseen count should be 2 (two reactions to my outgoing message).
        assert_eq!(s.get_group_unseen_reactions_count(chat_id), 2);
        let first = s.get_first_unseen_group_reaction(chat_id).unwrap();
        assert_eq!(first.target_guid, my_guid);

        // Mark all seen.
        let n = s.mark_group_reactions_as_seen_for_message(chat_id, my_guid);
        assert_eq!(n, 2);
        assert_eq!(s.get_group_unseen_reactions_count(chat_id), 0);
    }

    // ── Mediators ────────────────────────────────────────────────────────────

    #[test]
    fn first_mediator_becomes_default_and_name_survives_reseed() {
        let (s, _d) = temp_storage();
        assert!(s.get_default_mediator().is_none());

        s.add_mediator(fake_pubkey(0xE0), "Family".into()).unwrap();
        s.add_mediator(fake_pubkey(0xE1), "".into()).unwrap();

        // First registration wins the default flag; the second does not steal it.
        assert_eq!(s.get_default_mediator().unwrap(), fake_pubkey(0xE0));

        // Startup re-seeding passes an empty name — it must not wipe the label.
        s.add_mediator(fake_pubkey(0xE0), "".into()).unwrap();
        let meds = s.get_mediators();
        assert_eq!(meds.len(), 2);
        assert_eq!(meds[0].pubkey, fake_pubkey(0xE0)); // default sorts first
        assert_eq!(meds[0].name, "Family");
        assert!(meds[0].is_default);
        assert!(!meds[1].is_default);
    }

    #[test]
    fn set_default_moves_the_flag_and_rejects_unknown() {
        let (s, _d) = temp_storage();
        s.add_mediator(fake_pubkey(0xE0), "A".into()).unwrap();
        s.add_mediator(fake_pubkey(0xE1), "B".into()).unwrap();

        s.set_default_mediator(fake_pubkey(0xE1)).unwrap();
        assert_eq!(s.get_default_mediator().unwrap(), fake_pubkey(0xE1));
        assert_eq!(s.get_mediators().iter().filter(|m| m.is_default).count(), 1);

        assert!(s.set_default_mediator(fake_pubkey(0xEE)).is_err());
    }

    #[test]
    fn saving_a_chat_registers_its_mediator() {
        let (s, _d) = temp_storage();
        s.save_group_chat(
            9001, "G".into(), "".into(), None,
            fake_pubkey(0xF0), fake_pubkey(0xF1), vec![0; 32],
            0,
        ).unwrap();
        let meds = s.get_mediators();
        assert_eq!(meds.len(), 1);
        assert_eq!(meds[0].pubkey, fake_pubkey(0xF0));
        assert_eq!(meds[0].chat_count, 1);
        assert!(meds[0].is_default);
    }

    #[test]
    fn delete_mediator_is_refused_while_chats_exist_then_promotes_default() {
        let (s, _d) = temp_storage();
        s.save_group_chat(
            9002, "G".into(), "".into(), None,
            fake_pubkey(0xF0), fake_pubkey(0xF1), vec![0; 32],
            0,
        ).unwrap();
        s.add_mediator(fake_pubkey(0xF5), "spare".into()).unwrap();

        // 0xF0 hosts a chat and is the default — removal must be refused.
        assert!(s.delete_mediator(fake_pubkey(0xF0)).is_err());
        assert_eq!(s.get_mediators().len(), 2);

        // Once the chat is gone the mediator can go, and the spare inherits
        // the default flag rather than leaving new chats homeless.
        s.delete_group_chat(9002).unwrap();
        s.delete_mediator(fake_pubkey(0xF0)).unwrap();
        let meds = s.get_mediators();
        assert_eq!(meds.len(), 1);
        assert_eq!(meds[0].pubkey, fake_pubkey(0xF5));
        assert!(meds[0].is_default);
    }

    #[test]
    fn invite_notice_queue_survives_until_cleared() {
        let (s, _d) = temp_storage();
        let bob = fake_pubkey(0xB0);
        let m1 = fake_pubkey(0xE0);
        let m2 = fake_pubkey(0xE1);

        s.queue_invite_notice(bob.clone(), m1.clone()).unwrap();
        s.queue_invite_notice(bob.clone(), m2.clone()).unwrap();
        // Re-queuing the same pair refreshes rather than duplicating.
        s.queue_invite_notice(bob.clone(), m1.clone()).unwrap();
        assert_eq!(s.get_pending_invite_notices(bob.clone()).len(), 2);
        assert_eq!(s.get_contacts_with_pending_notices(), vec![bob.clone()]);

        s.clear_invite_notice(bob.clone(), m1);
        assert_eq!(s.get_pending_invite_notices(bob.clone()), vec![m2.clone()]);
        s.clear_invite_notice(bob.clone(), m2);
        assert!(s.get_pending_invite_notices(bob).is_empty());
        assert!(s.get_contacts_with_pending_notices().is_empty());
    }

    #[test]
    fn mediator_invitation_dedupes_by_mediator() {
        let (s, _d) = temp_storage();
        let mediator = fake_pubkey(0xE0);

        s.add_mediator_invitation(mediator.clone(), fake_pubkey(0xA1)).unwrap();
        // A second contact pointing at the same server is one decision, and
        // the latest inviter is the one worth showing.
        s.add_mediator_invitation(mediator.clone(), fake_pubkey(0xA2)).unwrap();

        let invitations = s.get_mediator_invitations();
        assert_eq!(invitations.len(), 1);
        assert_eq!(invitations[0].mediator_pubkey, mediator);
        assert_eq!(invitations[0].from_pubkey, fake_pubkey(0xA2));

        s.delete_mediator_invitation(mediator).unwrap();
        assert!(s.get_mediator_invitations().is_empty());
    }

    #[test]
    fn deleting_a_mediator_survives_config_reseeding() {
        let (s, _d) = temp_storage();
        let builtin = fake_pubkey(0xD0);

        // First launch: config default gets seeded.
        s.seed_mediator(builtin.clone()).unwrap();
        assert_eq!(s.get_mediators().len(), 1);

        // User removes it, then the app restarts and seeds again.
        s.delete_mediator(builtin.clone()).unwrap();
        s.seed_mediator(builtin.clone()).unwrap();
        assert!(s.get_mediators().is_empty(), "removal must not be undone by seeding");

        // Adding it back by hand is explicit, so it sticks — including across
        // another round of seeding.
        s.add_mediator(builtin.clone(), "Mimir".into()).unwrap();
        s.seed_mediator(builtin.clone()).unwrap();
        let meds = s.get_mediators();
        assert_eq!(meds.len(), 1);
        assert_eq!(meds[0].name, "Mimir");
    }
}
