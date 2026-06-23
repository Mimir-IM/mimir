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
        let raw = self.inner.storage.get_contact_flags(pubkey);
        // Apply user policy: when "accept messages from contacts only" is
        // on, treat strangers as blocked so the network layer drops their
        // contact requests / messages / info / calls uniformly. Blocked
        // (-1) and accepted contacts (1) pass through unchanged.
        if raw == 0
            && self.inner.accept_only_from_contacts.load(std::sync::atomic::Ordering::Relaxed)
        {
            -1
        } else {
            raw
        }
    }
}
