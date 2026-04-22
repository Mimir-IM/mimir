//! Internal FilesEventListener — forward progress, handle completion.

use std::sync::Arc;
use tracing::error;
use crate::callbacks::FilesEventListener;
use super::inner::AppInner;

pub(crate) struct InternalFilesHandler {
    pub inner: Arc<AppInner>,
}

impl FilesEventListener for InternalFilesHandler {
    fn on_upload_progress(&self, _file_hash: Vec<u8>, message_guid: i64, bytes_sent: u64, total_bytes: u64) {
        self.inner.listener().on_file_progress(message_guid, bytes_sent as i64, total_bytes as i64, true);
    }

    fn on_upload_complete(&self, _file_hash: Vec<u8>, _message_guid: i64) {
        // Upload completion is handled by the calling operation (send_group_message, etc.)
    }

    fn on_upload_error(&self, _file_hash: Vec<u8>, message_guid: i64, error_msg: String) {
        error!("Upload error for guid {message_guid}: {error_msg}");
    }

    fn on_download_progress(&self, _file_hash: Vec<u8>, message_guid: i64, bytes_received: u64, total_bytes: u64) {
        self.inner.listener().on_file_progress(message_guid, bytes_received as i64, total_bytes as i64, false);
    }

    fn on_download_complete(&self, _file_hash: Vec<u8>, message_guid: i64, file_path: String) {
        // Notify listener — the caller that initiated the download handles the rest.
        self.inner.listener().on_file_downloaded(0, message_guid, file_path);
    }

    fn on_download_error(&self, _file_hash: Vec<u8>, message_guid: i64, error_msg: String) {
        error!("Download error for guid {message_guid}: {error_msg}");
    }
}
