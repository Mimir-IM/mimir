//! Internal InfoProvider implementation — reads/writes contact info from storage.

use std::sync::Arc;
use crate::callbacks::InfoProvider;
use crate::types::ContactInfo;
use super::inner::AppInner;

pub(crate) struct InternalInfoProvider {
    pub inner: Arc<AppInner>,
}

impl InfoProvider for InternalInfoProvider {
    fn get_my_info(&self, since_time: i64) -> Option<ContactInfo> {
        let account = self.inner.storage.get_account(1)?;
        if account.updated_at <= since_time {
            return None;
        }
        let avatar = if account.avatar.is_empty() {
            None
        } else {
            std::fs::read(self.inner.storage.resolve_avatar_path(&account.avatar)).ok()
        };
        Some(ContactInfo {
            nickname: account.name,
            info: account.info,
            avatar,
            update_time: account.updated_at,
        })
    }

    fn get_contact_update_time(&self, pubkey: Vec<u8>) -> i64 {
        self.inner.storage.get_contact_update_time(pubkey)
    }

    fn update_contact_info(&self, pubkey: Vec<u8>, info: ContactInfo) {
        let contact_id = self.inner.storage.get_contact_id(pubkey.clone());
        if contact_id == 0 { return; }

        // Update name only if not locally renamed.
        if let Some(contact) = self.inner.storage.get_contact(contact_id) {
            if !contact.renamed {
                let _ = self.inner.storage.rename_contact(contact_id, info.nickname, false);
            }
        }
        let _ = self.inner.storage.update_contact_info(contact_id, info.info);
        if let Some(avatar_data) = info.avatar {
            let _ = self.inner.storage.update_contact_avatar(contact_id, avatar_data);
        }
    }

    fn get_files_dir(&self) -> String {
        self.inner.attachments_dir()
    }

    fn get_contact_flags(&self, pubkey: Vec<u8>) -> i32 {
        // Report the stored permission as-is: -1 explicitly blocked,
        // 0 stranger, 1 contact.
        //
        // The "accept messages from contacts only" policy is deliberately NOT
        // applied here. It used to map strangers (0) to -1, which reads as
        // "block everything" — but the message / info / call / file gates all
        // test `<= 0`, so 0 already blocks them. The only gate that
        // distinguishes the two is the contact-request one (`< 0`), so the
        // mapping's sole effect was to silently drop contact requests, leaving
        // the user unaddable by anyone. That contradicts the setting's own
        // description ("Choose who can send you messages") and is not what a
        // message-acceptance policy should do.
        //
        // An explicit block (-1) still stops contact requests, which is the
        // intended way to shut a specific peer out.
        self.inner.storage.get_contact_flags(pubkey)
    }

    fn allow_contact_request(&self, pubkey: Vec<u8>) -> bool {
        match self.inner.storage.get_contact_flags(pubkey) {
            // Explicitly blocked — never, regardless of the policy.
            f if f < 0 => false,
            // Already a contact: their request is the auto-accept handshake
            // (both sides added each other), so it must always get through.
            f if f > 0 => true,
            // A stranger: this is exactly what the user's "who can send you
            // contact requests" preference governs.
            _ => !self.inner.block_stranger_contact_requests
                .load(std::sync::atomic::Ordering::Relaxed),
        }
    }

    fn get_pending_contact_request(&self, pubkey: Vec<u8>) -> Option<String> {
        self.inner.storage.get_pending_outgoing_request(pubkey)
    }

    fn get_pending_invite_notices(&self, pubkey: Vec<u8>) -> Vec<Vec<u8>> {
        self.inner.storage.get_pending_invite_notices(pubkey)
    }

    fn clear_invite_notice(&self, pubkey: Vec<u8>, mediator_pubkey: Vec<u8>) {
        self.inner.storage.clear_invite_notice(pubkey, mediator_pubkey);
    }
}
