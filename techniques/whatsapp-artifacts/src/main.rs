use martyrdom_app_records::*;
use std::collections::HashMap;
fn main() -> Result {
    run(|i| {
        let db = Db::open(i)?;
        let mut matched = false;
        let mut jids = HashMap::new();
        db.scan("jid", "id=_id jid=raw_string", |r, _| {
            if let (Some(n), Some(s)) = (r["id"].as_i64(), r["jid"].as_str()) {
                if s.len() < 256 {
                    jids.insert(n, s.to_string());
                }
            }
            Ok(())
        })?;
        for (table, kind, spec) in [
            (
                "message",
                "chat.message",
                "message_id=_id key_id conversation_id=chat_row_id sender_row=sender_jid_row_id from_me text=text_data time=timestamp message_type",
            ),
            (
                "messages",
                "chat.message",
                "message_id=_id|id key_id conversation_id=key_remote_jid|chat_id sender_id=remote_resource|sender from_me=key_from_me text=data|body|text time=timestamp media_name media_mime_type latitude longitude",
            ),
            (
                "chat",
                "chat.conversation",
                "conversation_id=_id jid_row=jid_row_id title=subject time=created_timestamp",
            ),
            (
                "chat_list",
                "chat.conversation",
                "conversation_id=key_remote_jid title=subject time=creation",
            ),
            (
                "wa_contacts",
                "chat.contact",
                "contact_id=jid display_name number status",
            ),
            (
                "call_log",
                "chat.call",
                "call_id jid_row=jid_row_id time=timestamp duration video_call from_me call_result",
            ),
            (
                "message_media",
                "chat.attachment",
                "message_id=message_row_id file_path mime_type file_size media_name",
            ),
            (
                "message_location",
                "chat.location",
                "message_id=message_row_id latitude longitude location_name",
            ),
            (
                "message_add_on",
                "chat.reaction",
                "message_id=parent_message_row_id sender_row=sender_jid_row_id reaction=reaction_text time=timestamp",
            ),
            (
                "ZWAMESSAGE",
                "chat.message",
                "message_id=Z_PK key_id=ZSTANZAID conversation_id=ZCHATSESSION sender_id=ZFROMJID recipient_id=ZTOJID text=ZTEXT time=ZMESSAGEDATE from_me=ZISFROMME message_type=ZMESSAGETYPE",
            ),
            (
                "ZWACHATSESSION",
                "chat.conversation",
                "conversation_id=Z_PK jid=ZCONTACTJID title=ZPARTNERNAME time=ZLASTMESSAGEDATE",
            ),
            (
                "ZWAMEDIAITEM",
                "chat.attachment",
                "message_id=ZMESSAGE file_path=ZMEDIALOCALPATH file_size=ZFILESIZE latitude=ZLATITUDE longitude=ZLONGITUDE",
            ),
            (
                "ZWAADDRESSBOOKCONTACT",
                "chat.contact",
                "contact_id=ZWHATSAPPID|ZJID display_name=ZFULLNAME|ZFIRSTNAME number=ZPHONENUMBER",
            ),
        ] {
            matched |= db.scan(table, spec, |mut r, p| {
                if kind == "chat.reaction" && r["reaction"].is_null() {
                    return Ok(());
                }
                for (key, out) in [("sender_row", "sender_id"), ("jid_row", "jid")] {
                    if let Some(j) = r[key].as_i64().and_then(|n| jids.get(&n)) {
                        r[out] = json!(j)
                    }
                }
                r["platform"] = json!("whatsapp");
                i.record(
                    kind,
                    "Communications",
                    timestamp(
                        &r["time"],
                        if table.starts_with('Z') {
                            "apple"
                        } else {
                            "ms"
                        },
                    ),
                    r,
                    p,
                )
            })?;
        }
        if !matched {
            i.warn("Unsupported WhatsApp schema")
        }
        Ok(())
    })
}
