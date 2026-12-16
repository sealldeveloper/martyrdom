use martyrdom_app_records::*;
use std::collections::HashMap;
fn main() -> Result {
    run(|i| {
        let db = Db::open(i)?;
        let mut apps = HashMap::new();
        db.scan(
            "NotificationHandler",
            "id=RecordId app=PrimaryId",
            |r, _| {
                if let (Some(id), Some(app)) = (r["id"].as_i64(), r["app"].as_str()) {
                    if apps.len() < 10000 && app.len() < 1024 {
                        apps.insert(id, app.to_owned());
                    }
                }
                Ok(())
            },
        )?;
        if !db.scan("Notification","id handler_id=HandlerId type payload arrival=ArrivalTime expiration=ExpiryTime|ExpirationTime tag group=Group",|mut r,p|{
 if let Some(app)=r["handler_id"].as_i64().and_then(|k|apps.get(&k)){r["application"]=json!(app)}
 if let Some(xml)=r["payload"].as_str(){let text=xml.trim_matches(['\u{feff}','\0']);if let Ok(doc)=roxmltree::Document::parse(text){let preview=doc.descendants().filter(|n|n.has_tag_name("text")).filter_map(|n|n.text()).collect::<Vec<_>>().join("\n");if !preview.is_empty(){r["preview"]=json!(preview)}}}
 r["expires_at"]=json!(timestamp(&r["expiration"],"filetime"));i.record("windows.notification","Windows",timestamp(&r["arrival"],"filetime"),r,p)
 })?{i.warn("Unsupported Notification schema")}
        Ok(())
    })
}
