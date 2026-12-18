# Odoo SCB Data Bridge System

ระบบโอนย้ายไฟล์อัตโนมัติสำหรับเชื่อมต่อข้อมูลระหว่าง Odoo ERP และ ธนาคารไทยพาณิชย์ (SCB) พัฒนาด้วยสถาปัตยกรรมระดับองค์กร:
- **Core Microservice (Go)**: ทำงานเป็น Windows Service เบื้องหลัง รองรับ Embedded SFTP Inbound Server, Cron Outbound Scheduler (FTPS/SFTP + SSH Private Key), **SCBBCMHash.jar** (SCB BRD v1.5 Validation + SHA-1 + `.ctrl`), **Embedded Remote MCP Server** สำหรับเชื่อมต่อ AI ผ่าน Tailscale, Local REST API, และ SQLite Database
- **Service Monitor GUI (Electron Desktop App)**: หน้าต่างควบคุมและติดตามสถานะแบบ Desktop Application สไตล์ Visual Studio Code / Microsoft Fluent UI ทันสมัย พร้อมหน้าจัดการ **AI / Remote MCP Server & Token Manager** และดู **MCP Activity Logs แยกตาม Token**
- **Installer Wizard (Inno Setup)**: ตัวติดตั้งสำเร็จรูปพร้อมฝัง Eclipse Temurin JRE 8 + `SCBBCMHash.jar` + Windows Service และ Firewall Rules อัตโนมัติ
- **Antigravity Plugin (`plugins/odoo-scb-bridge/`)**: Plugin พร้อม **MCP App Panel** ฝังใน Antigravity สำหรับเชื่อมต่อตรวจสอบระบบ/Logs และสั่งงานที่ปลอดภัยจากระยะไกลผ่าน Tailscale

---

## สถาปัตยกรรมระบบ (Project Architecture)

```
odoo-scb-bridge/
├── cmd/
│   ├── service/            # Core Windows Service entry point (Go)
│   └── mcp-server/         # Standalone MCP Server CLI (optional)
├── electron/               # Electron Desktop App (Main & Preload Process)
├── internal/
│   ├── api/                # Local REST API Server (Port 9527) สำหรับ GUI
│   ├── database/           # SQLite Database Layer (Audit Logs, Accounts, Config, MCP Tokens)
│   ├── inbound/            # Inbound Pull Worker (SCB Return Files + .ctrl pairing)
│   ├── mcpserver/          # Embedded Remote MCP Server (Hardened Streamable HTTP + OAuth 2.1)
│   ├── models/             # Data Entities & Transfer Objects
│   ├── outbound/           # Outbound File Transfer Handlers (SCBBCMHash + PGP + SFTP + .ctrl)
│   ├── scbhash/            # Java 8 SCBBCMHash.jar Runner (Space-free staging + Validation parser)
│   ├── scheduler/          # Cron Job Scheduler สำหรับรอบส่งไฟล์
│   ├── server/sftp/        # Embedded Inbound SFTP Server
│   ├── ui/                 # Modern GUI Web Assets (HTML/CSS/JS)
│   └── utils/              # Hash, PGP, SSH Auth, File, Logging Utilities
├── plugins/
│   └── odoo-scb-bridge/    # Antigravity Plugin (MCP Proxy + Embedded MCP App UI + Skills + Rules)
├── scripts/
│   └── setup-scb-runtime.ps1 # สคริปต์ดาวน์โหลด Eclipse Temurin JRE 8 อัตโนมัติ (ข้ามหากมีอยู่แล้ว)
├── third_party/
│   ├── jre/                # Portable JRE 8 สำหรับแพ็กเข้า Installer (ignored by Git)
│   └── scb_hash/           # SCBBCMHash.jar + config/ (SCB e-Integration)
├── icon/                   # Application Assets (.ico, .png)
├── dist/                   # โฟลเดอร์เก็บโปรแกรม Binaries
│   ├── bridge_service.exe  # Core Windows Service
│   └── ServiceMonitor.exe  # Electron GUI Application
├── output/                 # โฟลเดอร์เก็บตัวติดตั้ง Setup Wizard
│   └── OdooSCBBridgeSetup.exe
├── build.bat               # สคริปต์คอมไพล์ระบบทั้งหมดในคำสั่งเดียว
├── installer.iss           # สคริปต์ Inno Setup สำหรับสร้าง Installer
└── package.json            # Electron packaging configuration
```

---

## การคอมไพล์และ Build โปรแกรม (Build Instructions)

เพียงรันไฟล์ [build.bat](file:///c:/Users/LENOVO/Documents/GitHub/odoo-scb-bridge/build.bat) ผ่าน Command Prompt หรือ Terminal:

```cmd
build.bat
```

ก่อนเริ่ม Build สคริปต์จะแสดงเมนูให้เลือก Build only (ค่าเริ่มต้น คงเลขเดิม), Update Version for Production หรือ Exit/Cancel หากเลือกอัปเดต จะให้เลือกระดับ Patch, Minor หรือ Major และเพิ่มเลขระดับนั้น 1 ตามหลัก Semantic Versioning

ขั้นตอนการทำงานของสคริปต์:
1. ตรวจสอบ Portable JRE 8 ใน `third_party\jre\bin\java.exe` (หากยังไม่มีจะรัน `scripts\setup-scb-runtime.ps1` ดาวน์โหลด Eclipse Temurin JRE 8 ให้อัตโนมัติ หากมีแล้วจะข้ามทันที)
2. คอมไพล์ Go Microservice เป็น `dist\bridge_service.exe` (ฝัง Embedded MCP Server มาในตัว)
3. คอมไพล์และแพ็กเกจ Electron Desktop App เป็น `dist\ServiceMonitor.exe` (รวมทั้ง `dist_electron\win-unpacked`)
4. คอมไพล์ Inno Setup Wizard สร้างเป็น `output\OdooSCBBridgeSetup.exe` (รวม JRE 8 + `SCBBCMHash.jar` + Monitor App + Service)
5. แพ็กเกจ Antigravity Plugin สร้างเป็น `output\odoo-scb-bridge-plugin.zip` (พร้อมลากวางอัปโหลดในหน้า **Plugins → Add** ของ Antigravity)

---

## ขั้นตอนการติดตั้งใช้งาน (Installation & Deployment)

1. นำไฟล์ติดตั้งจากโฟลเดอร์ **`output\OdooSCBBridgeSetup.exe`** ไปติดตั้งลงบนเครื่องเป้าหมาย
2. รันตัวติดตั้งในฐานะ Administrator
3. ตัวติดตั้งจะทำการ:
   - สร้างโฟลเดอร์สำหรับรับ-ส่งไฟล์ (`data\inbound`, `data\outbound`, `data\temp`)
   - เปิดพอร์ต Firewall สำหรับ SFTP (พอร์ต 2222)
   - ติดตั้งและสั่งเริ่มทำงาน **OdooSCBBridge Windows Service** อัตโนมัติ
   - สร้าง Desktop Shortcut และเปิดหน้าจอ **Odoo SCB Bridge Monitor** ขึ้นมาพร้อมใช้งานทันที

---

## คุณสมบัติเด่น (Features)

- **Audit Logs ละเอียดทุกกิจกรรม**: บันทึก Log การเข้าสู่ระบบ SFTP, การรับไฟล์ Inbound พร้อม Hash (SHA-256), และผลการส่งไฟล์ Outbound ลง SQLite
- **SFTP Account Management**: เพิ่ม แก้ไข เปิด/ปิดการใช้งาน หรือลบบัญชี SFTP ได้แบบ Real-time ผ่านหน้า GUI
- **Inbound & Outbound Automation**: ตั้งรอบเวลาส่งไฟล์อัตโนมัติ พร้อมปุ่ม Manual Trigger ส่งไฟล์ทดสอบทันที
- **Enterprise Dark UI**: หน้ากากโปรแกรมแบบ Modern VS Code Theme ดูสบายตา ตอบสนองรวดเร็ว มี Notification Toast แจ้งเตือนสถานะ
- **SCB BRD v1.5 Ready**: รองรับ SCBBCMHash.jar, Binary OpenPGP (`.gpg`), SSH Private Key Auth, และการสร้าง/จับคู่ไฟล์ `.ctrl` ครบทั้งขาออกและขาเข้า
- **Embedded Remote MCP Server + Antigravity Plugin**: เชื่อมต่อ AI ผ่าน Tailscale เพื่อตรวจสอบสถานะและวิเคราะห์ Log ได้อย่างปลอดภัย พร้อมระบบจัดการ Token และดูประวัติการใช้งาน MCP แยกตาม Token

---

## การเชื่อมต่อ AI ผ่าน Remote MCP (รองรับ Google Antigravity, Claude, และ OpenAI / GPT)

ระบบฝัง **Embedded Remote MCP Server** ไว้ใน `bridge_service.exe` แล้ว ทำให้เชื่อมต่อผ่าน **Tailscale** ได้โดยไม่ต้องเปิด Port สู่สาธารณะ และบันทึกประวัติการเรียกใช้งานแยกตามชื่อ Token ทุกคำสั่ง

### ขั้นตอนเตรียมการฝั่ง Server (ทำครั้งเดียวสำหรับทุกค่าย)
1. ติดตั้งและล็อกอิน **Tailscale** บัญชีเดียวกันทั้งบนเครื่อง Server และเครื่องที่ใช้งาน AI
2. เปิดแอป **Odoo SCB Bridge Monitor** → ไปที่ **ตั้งค่า (Settings) → AI / Remote MCP Server & Token Manager**
3. กดปุ่ม **"ใช้ Tailscale IP: 100.x.y.z:9528"** (หรือ `127.0.0.1:9528` หากทดสอบในเครื่องเดียวกัน) → ติ๊ก **"เปิดใช้งาน Embedded MCP Server"** → กด **บันทึกและเริ่ม/หยุด MCP Server** จนป้ายด้านบนเป็น **`RUNNING`**
4. กด **"สร้าง Token ใหม่"** แยกตามอุปกรณ์/ค่าย AI (เช่น `Google Antigravity`, `Claude Code`, `Codex CLI`) เลือกสิทธิ์ `Read-Only` หรือ `Read + Actions` แล้วคัดลอก **Bearer Token** *(สามารถคลิกที่ชื่อ Token ในตารางเพื่อดู **MCP Activity Logs** ย้อนหลังได้)*

---

### ค่ายที่ 1: Google Antigravity (แนะนำ — มีแผง UI Sidebar + Skills + Rules ครบ)

#### วิธี A: อัปโหลดไฟล์ `.zip` ผ่านหน้า Plugins (ง่ายที่สุด ไม่ต้องมีซอร์สโค้ด)
1. ตรวจสอบว่าเครื่องมี **Node.js 18+**
2. นำไฟล์ **`output\odoo-scb-bridge-plugin.zip`** (สร้างอัตโนมัติจาก `build.bat`)
3. เปิด Antigravity → **Plugins → Add → New Plugin** → ลากไฟล์ `odoo-scb-bridge-plugin.zip` วางลงในกล่อง → กด **Add plugin** และเปิด **Enabled**
4. เปิดแผง **Odoo SCB Bridge** จาก **แถบ Sidebar ด้านซ้าย** (หรือปุ่ม `+` ที่ Side Pane) → กรอก **Tailscale IP** + **Bearer Token** → กด **"ทดสอบและเชื่อมต่อ (Test & Connect)"**

#### วิธี B: ต่อตรง Streamable HTTP โดยไม่ลง Plugin (ไม่ต้องมี Node.js)
เปิด **MCP Servers → Manage MCP Servers → View raw config** (`%USERPROFILE%\.gemini\antigravity\mcp_config.json`) แล้ววาง:
```json
{
  "mcpServers": {
    "odoo-scb-bridge": {
      "url": "http://<TAILSCALE_IP>:9528/mcp",
      "headers": {
        "Authorization": "Bearer <TOKEN>"
      }
    }
  }
}
```

---

### ค่ายที่ 2: Claude (Claude Code & Claude Desktop)

#### Claude Code (ต่อตรง Streamable HTTP — ไม่ต้องมีซอร์สโค้ดและไม่ต้องมี Node.js)
รันคำสั่งเดียวใน Terminal:
```powershell
claude mcp add -s user --transport http odoo-scb-bridge http://<TAILSCALE_IP>:9528/mcp --header "Authorization: Bearer <TOKEN>"
```
*(ลบ `-s user` ออกได้หากต้องการผูกเฉพาะโปรเจกต์ปัจจุบัน)*

#### Claude Desktop (ผ่าน `mcp-proxy.mjs` แบบ Stdio)
เพิ่มลงใน `%APPDATA%\Claude\claude_desktop_config.json` (ต้องมี Node.js 18+ และไฟล์ `mcp-proxy.mjs`):
```json
{
  "mcpServers": {
    "odoo-scb-bridge": {
      "command": "node",
      "args": ["C:\\path\\to\\mcp-proxy.mjs"],
      "env": {
        "BRIDGE_MCP_URL": "http://<TAILSCALE_IP>:9528/mcp",
        "BRIDGE_MCP_TOKEN": "<TOKEN>"
      }
    }
  }
}
```

---

### ค่ายที่ 3: OpenAI / GPT (Codex CLI & ข้อจำกัดของ ChatGPT Web)

#### OpenAI Codex CLI (รันบนเครื่องที่มี Tailscale — ไม่ต้องมีซอร์สโค้ด)
เพิ่มลงใน `%USERPROFILE%\.codex\config.toml`:
```toml
[mcp_servers.odoo-scb-bridge]
url = "http://<TAILSCALE_IP>:9528/mcp"
http_headers = { Authorization = "Bearer <TOKEN>" }
```
หรือรันผ่านคำสั่ง CLI:
```powershell
setx BRIDGE_MCP_TOKEN "<TOKEN>"
codex mcp add odoo-scb-bridge --url http://<TAILSCALE_IP>:9528/mcp --bearer-token-env-var BRIDGE_MCP_TOKEN
```

#### ChatGPT Web / ChatGPT Desktop
- **ไม่รองรับการต่อตรงเข้า IP Tailscale (`100.x.y.z`)** เนื่องจาก MCP Connector ของ ChatGPT ยิงมาจากคลาวด์ของ OpenAI และบังคับต้องเป็น `https://` สาธารณะ จึง**ไม่แนะนำ**ให้เปิดเกตเวย์การเงินออกอินเทอร์เน็ตสาธารณะ

---

### ความปลอดภัยและตัวเลือก HTTPS
- ทราฟฟิก `http://<TAILSCALE_IP>:9528/mcp` ที่วิ่งผ่าน Tailscale ถูกเข้ารหัส **End-to-End ด้วย WireGuard** ตั้งแต่ระดับ OS คนกลางไม่สามารถดักอ่าน Token ได้
- หากนโยบายองค์กรบังคับต้องเป็น `https://` ให้ตั้ง Listen Address บน Monitor App เป็น `127.0.0.1:9528` แล้วรันคำสั่งนี้บนเครื่อง Server:
  ```powershell
  tailscale serve --bg http://127.0.0.1:9528
  ```
  Tailscale จะออกใบรับรอง HTTPS (`https://<machine>.<tailnet>.ts.net/mcp`) ให้ใช้งานภายในวง Tailscale อัตโนมัติ

> ดูรายละเอียดเพิ่มเติมของ Antigravity Plugin ได้ที่ [plugins/odoo-scb-bridge/README.md](file:///c:/Users/LENOVO/Documents/GitHub/odoo-scb-bridge/plugins/odoo-scb-bridge/README.md)

## Offline Product Activation

This build uses a machine-bound, perpetual offline license. On an unlicensed installation, the monitor displays a request code containing the hashed device ID plus the computer and profile names. The license issuer signs a license for that device with Ed25519. The Windows service verifies the signature locally; the SFTP listener, scheduler, and data-management API remain disabled until verification succeeds.

### Customer activation

1. Install and open Odoo SCB Bridge Monitor.
2. Copy the **Activation Request Code** and send it to the license administrator through an approved channel.
3. Paste the returned **License Key** and choose **Activate**.

### Internal license issuer

- The Ed25519 signing key is kept in `.secrets/issuer-ed25519-private.pem`; it is ignored by Git and is not copied into the installer. The desktop app does not need this private key to start or run; it contains only the public verification key. Store the private key in an encrypted, access-controlled backup and restore it to the issuer machine after cloning the repository. The issuer build script stops with a clear message if the key is missing.
- Never replace a missing signing key with a random key while continuing to use existing app builds. A replacement key requires changing `publicKeyBase64` in `internal/license/license.go` to its matching public key, then rebuilding and redistributing the app. Previously issued licenses will not verify against the replacement public key. If no backup exists, treat this as a signing-key rotation and plan customer reactivation before distributing the new build.
- Build the internal-only issuer with `build-license-issuer.bat` and run `tools\OdooSCBBridgeLicenseIssuer.exe` from the repository root. Paste the customer's request code. Never give customers the issuer executable together with the private key.
- A license is valid only for the machine ID in its request code. Reinstallation on the same Windows machine normally preserves activation; hardware/OS changes may require re-issuance.

The installed application contains only the public verification key. Signed licenses cannot be edited or created without the private key. No software running entirely on a customer's computer can guarantee resistance to binary patching or an administrator using a debugger; strict tamper prevention requires a trusted online activation service and signed/code-integrity enforcement.
