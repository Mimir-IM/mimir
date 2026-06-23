//! Bridge from the internal `CallEventListener` trait (fired by
//! `CallClient`) to the FFI-surface `AppEventListener`. Lives alongside
//! the other internal handlers so `call_client` can be constructed lazily
//! when the user actually starts/joins a group call.

use std::sync::Arc;

use crate::call::{CallEventListener, CallParticipant};
use crate::types::GroupCallParticipant;

use super::inner::AppInner;

pub(crate) struct InternalCallHandler {
    pub inner: Arc<AppInner>,
}

impl CallEventListener for InternalCallHandler {
    fn on_joined(&self, session_id: [u8; 16]) {
        self.inner.listener().on_group_call_joined(session_id.to_vec());
    }

    fn on_participants(&self, session_id: [u8; 16], participants: Vec<CallParticipant>) {
        let mapped: Vec<GroupCallParticipant> = participants
            .into_iter()
            .map(|p| GroupCallParticipant {
                pubkey: p.pubkey.to_vec(),
                display_name: p.display_name,
                audio_config: p.audio_config,
                joined_at: p.joined_at,
            })
            .collect();
        self.inner
            .listener()
            .on_group_call_participants(session_id.to_vec(), mapped);
    }

    fn on_participant_event(
        &self,
        session_id: [u8; 16],
        event: u8,
        pubkey: [u8; 32],
        display_name: String,
    ) {
        self.inner.listener().on_group_call_participant_event(
            session_id.to_vec(),
            event,
            pubkey.to_vec(),
            display_name,
        );
    }

    fn on_audio(
        &self,
        session_id: [u8; 16],
        from_pubkey: [u8; 32],
        seq: u32,
        aac_frame: Vec<u8>,
    ) {
        self.inner
            .listener()
            .on_group_call_audio(session_id.to_vec(), from_pubkey.to_vec(), seq, aac_frame);
    }

    fn on_error(&self, code: u8, msg: String) {
        self.inner.listener().on_group_call_error(code, msg);
    }

    fn on_disconnected(&self) {
        self.inner.listener().on_group_call_disconnected();
    }
}
