# RMM (ScreenConnect / Splashtop / MeshAgent) and VNC Recovery

Standalone, opt-in, offline Martyrdom forensic technique (`org.martyrdom.remote.rmm-vnc`, protocol `martyrdom.plugin/v1`).

## Coverage

- **ScreenConnect / ConnectWise Control**:
  - `user.config` (XML via `roxmltree`): relay URL/host/port, session ID, instance ID, session title, session/participant type, timestamps -> `remote.saved_session`.
  - `Client*.log`, `ScreenConnect.ClientService*.log`, `*.log` under `ScreenConnect`: relay connections, technician joins, disconnections, file transfers, command execution, IPs -> `remote.log_event`.
- **Splashtop**:
  - `SPLog.txt`, `SRFeature*.log`, `agent_log.txt`, `*.log` under `Splashtop`: session start/end, remote account/email, device IDs, IPs, file transfer paths, timestamps -> `remote.log_event`.
- **MeshCentral / MeshAgent**:
  - `meshagent.msh`: `MeshName`, `MeshType`, `MeshID`, `ServerID`, `MeshServer`, `NodeID` -> `remote.saved_session`.
  - `meshagent.log`: connection/disconnection events, server URLs, `MeshID`/`NodeID`, IPs -> `remote.log_event`.
- **RealVNC / TightVNC / UltraVNC**:
  - `.vnc` connection files (`Password=`, `Host=`, `Port=`), `ultravnc.ini` (`passwd=`, `passwd2=`, port/transfer settings), and Windows Registry hives (`SOFTWARE` and `NTUSER.DAT` via `notatin`, including `ORL\WinVNC3`, `TightVNC\Server`, `RealVNC\vncserver`, `TightVNC\Viewer\History`).
  - Documented fixed-key DES-ECB decryption using the RFB/VNC bit-reversed fixed key (`[0x17, 0x52, 0x6B, 0x06, 0x23, 0x4E, 0x58, 0x07]` -> `[0xE8, 0x4A, 0xD6, 0x60, 0xC4, 0x72, 0x1A, 0xE0]`) supporting 8-byte, 9-byte, and 16-byte blobs (`decryption_method: "vnc_fixed_des_ecb"`, `decryption_authenticated: false`, `sensitivity: "secret"`, `attributes.secret_fields`).
