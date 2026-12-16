use martyrdom_app_records::*;
fn main() -> Result {
    run(|i| {
        let db = Db::open(i)?;
        let mut found = false;
        for (tables, kind, spec) in [
            (
                "message messages sms",
                "phone.message",
                "message_id=message_id|id conversation_id=thread_id|conversation_id address=address|sender text=body|text|content time=timestamp|date|message_timestamp status type=type|message_type device_id",
            ),
            (
                "contact contacts",
                "phone.contact",
                "contact_id=contact_id|id display_name=display_name|name phone_number=phone_number|number email device_id",
            ),
            (
                "address addresses",
                "phone.contact",
                "contact_id address=address|phone_number display_name",
            ),
            (
                "call_history call_log calls call",
                "phone.call",
                "call_id=call_id|id address=phone_number|number|address display_name duration type=call_type|type time=timestamp|start_time|date|call_timestamp device_id",
            ),
            (
                "notification notifications",
                "phone.notification",
                "notification_id=notification_id|id app=app_name|package_name|application_name title text=text|body|message time=timestamp|post_time|arrival_time device_id",
            ),
            (
                "device devices",
                "phone.device",
                "device_id=device_id|id name=device_name|name model account_id time=last_connected|last_sync_time",
            ),
            (
                "photo photos attachment attachments mms_part",
                "phone.media",
                "media_id=photo_id|attachment_id|id message_id path=local_path|file_path|path|uri name=file_name|name mime_type=content_type|mime_type time=timestamp|date_taken device_id",
            ),
        ] {
            for table in tables.split_whitespace() {
                found |= db.scan(table, spec, |r, p| {
                    if r.as_object().is_none_or(|o| o.len() < 2) {
                        return Ok(());
                    }
                    let epoch = match r["time"].as_i64() {
                        Some(116444736000000000..=400000000000000000) => "filetime",
                        Some(100000000000..=9999999999999) => "ms",
                        _ => "unix",
                    };
                    i.record(kind, "Communications", timestamp(&r["time"], epoch), r, p)
                })?;
            }
        }
        if !found {
            i.warn("No supported Phone Link tables")
        }
        Ok(())
    })
}
