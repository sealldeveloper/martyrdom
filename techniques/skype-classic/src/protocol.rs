//! Bounded native plugin/v1 JSONL transport; never echoes untrusted frames or SQLite diagnostics.
use std::{collections::HashSet, io::{BufRead, BufReader, Read, Write}, sync::{Arc, atomic::{AtomicBool, Ordering}, mpsc}, thread};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use crate::{Config, Error, Input, Observation, Stats, parse};
const MAX_FRAME: usize = 64 * 1024;
const MAX_OUTPUT: u64 = (i64::MAX - 1) as u64;
const MAX_INPUTS: usize = 128;

#[derive(Deserialize)]
#[serde(tag="type", rename_all="lowercase", deny_unknown_fields)]
enum Command {
    Start { protocol: String, run_id: String, #[serde(default="default_config")] config: Value },
    Input { input_id: String, staged_path: std::path::PathBuf,
        #[serde(default)] object_id: Option<Value>,
        #[serde(default)] companions: Vec<std::path::PathBuf>,
        #[serde(default)] metadata: Map<String, Value> },
    Cancel, Finish,
}
fn default_config() -> Value { json!({}) }
enum Inbound { Command(Command), Invalid, End }

pub fn run<R: Read + Send + 'static, W: Write>(reader: R, writer: W) -> Result<(), Error> {
    let cancelled = Arc::new(AtomicBool::new(false));
    let (tx, rx) = mpsc::sync_channel(8);
    let reader_cancelled = cancelled.clone();
    let mut output = Output { writer, written: 0 };
    if thread::Builder::new().name("skype-protocol-reader".into()).spawn(move || read_commands(BufReader::new(reader), tx, reader_cancelled)).is_err() {
        return output.fail(None, Error::Protocol);
    }
    let mut config = None;
    let mut inputs = HashSet::new();
    let mut total_bytes = 0u64;
    loop {
        let command = rx.recv().map_err(|_| Error::Protocol)?;
        match command {
            Inbound::Command(Command::Start { protocol, run_id, config: requested }) => {
                if config.is_some() || protocol != "martyrdom.plugin/v1" || !valid_id(&run_id) { return output.fail(None, Error::Protocol); }
                let parsed = match Config::from_json(&requested) { Ok(c) => c, Err(e) => return output.fail(None,e) };
                config = Some(parsed);
                if let Err(e) = output.frame(&json!({"type":"ready","plugin_version":env!("CARGO_PKG_VERSION")})) { return output.fail(None,e); }
            }
            Inbound::Command(Command::Input { input_id, staged_path, object_id, companions, metadata }) => {
                if config.is_none() || !valid_id(&input_id) || inputs.len() >= MAX_INPUTS || !inputs.insert(input_id.clone()) {
                    return output.fail(Some(&input_id), Error::Protocol);
                }
                let configured = config.expect("checked");
                if total_bytes >= configured.max_input_bytes { return output.fail(Some(&input_id), Error::Limit); }
                let input = Input { input_id: input_id.clone(), staged_path, object_id, companions, metadata };
                match parse(&input, Config { max_input_bytes: configured.max_input_bytes - total_bytes }, &cancelled) {
                    Ok((stats, observations)) => {
                        if cancelled.load(Ordering::Relaxed) { return output.fail(Some(&input_id), Error::Cancelled); }
                        total_bytes += stats.bytes_read;
                        for item in observations {
                            let frame = match item {
                                Observation::Warning(code, message) => json!({"type":"warning","input_id":input_id,"code":code,"message":message}),
                                Observation::Artifact(artifact) => json!({"type":"artifact","input_id":input_id,"artifact":artifact}),
                            };
                            if let Err(e) = output.frame(&frame) { return output.fail(Some(&input_id),e); }
                        }
                        if let Err(e) = output.complete(&input_id,&stats) { return output.fail(Some(&input_id),e); }
                    }
                    Err(e) => return output.fail(Some(&input_id),e),
                }
            }
            Inbound::Command(Command::Cancel) => return output.fail(None,Error::Cancelled),
            Inbound::Command(Command::Finish) | Inbound::End => {
                if config.is_none() { return output.fail(None,Error::Protocol); }
                return output.writer.flush().map_err(Error::Io);
            }
            Inbound::Invalid => return output.fail(None,Error::Protocol),
        }
    }
}
fn valid_id(s:&str)->bool { !s.is_empty() && s.len() <= 128 && s.bytes().all(|c| c.is_ascii_alphanumeric() || b"._:-".contains(&c)) }
fn read_commands<R:BufRead>(mut reader:R,tx:mpsc::SyncSender<Inbound>,cancelled:Arc<AtomicBool>) {
    loop {
        let line=match bounded_line(&mut reader) { Ok(Some(l))=>l, Ok(None)=>break, Err(_)=> {let _=tx.send(Inbound::Invalid);return;} };
        if line.iter().all(u8::is_ascii_whitespace) {continue;}
        let inbound=match serde_json::from_slice::<Command>(&line) {
            Ok(Command::Cancel)=> { cancelled.store(true,Ordering::Relaxed); Inbound::Command(Command::Cancel) },
            Ok(cmd)=>Inbound::Command(cmd), Err(_)=>Inbound::Invalid,
        };
        let finish=matches!(inbound,Inbound::Command(Command::Finish));
        if tx.send(inbound).is_err() || finish {return;}
    }
    let _=tx.send(Inbound::End);
}
fn bounded_line<R:BufRead>(reader:&mut R)->Result<Option<Vec<u8>>,Error> {
    let mut line=Vec::new();
    loop {
        let buf=reader.fill_buf()?;
        if buf.is_empty(){return Ok(if line.is_empty(){None}else{Some(line)});}
        let count=buf.iter().position(|b|*b==b'\n').map_or(buf.len(),|p|p+1);
        if line.len().saturating_add(count)>MAX_FRAME {return Err(Error::Protocol);}
        let end=buf[count-1]==b'\n'; line.extend_from_slice(&buf[..count]); reader.consume(count);
        if end {return Ok(Some(line));}
    }
}
struct Output<W>{writer:W,written:u64}
impl<W:Write> Output<W>{
    fn frame(&mut self,v:&Value)->Result<(),Error>{
        let mut bytes=serde_json::to_vec(v).map_err(|_|Error::Protocol)?; bytes.push(b'\n');
        let next=self.written.checked_add(bytes.len() as u64).ok_or(Error::Output)?;
        if next>MAX_OUTPUT || bytes.len()>MAX_FRAME {return Err(Error::Output);}
        self.writer.write_all(&bytes)?; self.writer.flush()?; self.written=next; Ok(())
    }
    fn fail(&mut self,id:Option<&str>,e:Error)->Result<(),Error>{
        let mut v=json!({"type":"error","code":e.code(),"message":e.to_string(),"recoverable":false});
        if let Some(id)=id {v["input_id"]=json!(id);}
        let _=self.frame(&v); Err(e)
    }
    fn complete(&mut self,id:&str,stats:&Stats)->Result<(),Error>{
        self.frame(&json!({"type":"complete","input_id":id,"stats":stats}))
    }
}
