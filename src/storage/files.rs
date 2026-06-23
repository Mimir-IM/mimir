//! Cross-table queries for file/image attachments.
//!
//! File attachments (msg_type 1 = image, msg_type 3 = file) are recorded in
//! the normal message rows, with a JSON blob in the `data` column that carries
//! `name` (on-disk storage name), `originalName` (what the user saw when
//! sending), `size`, and `mimeType`. This module exposes a unified view over
//! both P2P and group chat attachments so the "Files" tab can list them all.

use serde_json::Value;

use super::{FileItem, MimirStorage};

impl MimirStorage {
    /// All file/image attachments across every contact and group chat,
    /// newest first. Malformed JSON payloads are silently skipped rather
    /// than aborting the whole scan.
    pub fn get_all_file_items(&self) -> Vec<FileItem> {
        let conn = self.db();
        let mut items: Vec<FileItem> = Vec::new();

        // P2P messages.
        if let Ok(mut stmt) = conn.prepare(
            "SELECT data, send_time, contact_id, msg_type FROM messages
             WHERE (msg_type = 1 OR msg_type = 3) AND data IS NOT NULL"
        ) {
            let rows = stmt.query_map([], |row| {
                let data: Vec<u8> = row.get(0)?;
                let send_time: i64 = row.get(1)?;
                let contact_id: i64 = row.get(2)?;
                let msg_type: i32 = row.get(3)?;
                Ok((data, send_time, contact_id, msg_type))
            });
            if let Ok(rows) = rows {
                for row in rows.flatten() {
                    if let Some(mut item) = parse_file_item(&row.0, row.1, row.3 == 1) {
                        item.contact_id = row.2;
                        items.push(item);
                    }
                }
            }
        }

        // Group messages.
        if let Ok(mut stmt) = conn.prepare(
            "SELECT data, send_time, chat_id, msg_type FROM group_messages
             WHERE (msg_type = 1 OR msg_type = 3) AND data IS NOT NULL"
        ) {
            let rows = stmt.query_map([], |row| {
                let data: Vec<u8> = row.get(0)?;
                let send_time: i64 = row.get(1)?;
                let chat_id: i64 = row.get(2)?;
                let msg_type: i32 = row.get(3)?;
                Ok((data, send_time, chat_id, msg_type))
            });
            if let Ok(rows) = rows {
                for row in rows.flatten() {
                    if let Some(mut item) = parse_file_item(&row.0, row.1, row.3 == 1) {
                        item.chat_id = row.2;
                        items.push(item);
                    }
                }
            }
        }

        items.sort_by(|a, b| b.send_time.cmp(&a.send_time));
        items
    }
}

fn parse_file_item(data: &[u8], send_time: i64, is_image: bool) -> Option<FileItem> {
    let s = std::str::from_utf8(data).ok()?;
    let json: Value = serde_json::from_str(s).ok()?;
    let storage_name = json.get("name").and_then(|v| v.as_str())?.to_string();
    if storage_name.is_empty() {
        return None;
    }
    let original_name = json.get("originalName").and_then(|v| v.as_str())
        .unwrap_or(storage_name.as_str())
        .to_string();
    let size = json.get("size").and_then(|v| v.as_i64()).unwrap_or(0);
    let mime_type = json.get("mimeType").and_then(|v| v.as_str())
        .unwrap_or("application/octet-stream")
        .to_string();

    Some(FileItem {
        storage_name,
        original_name,
        size,
        mime_type,
        send_time,
        is_image,
        contact_id: 0,
        chat_id: 0,
    })
}
