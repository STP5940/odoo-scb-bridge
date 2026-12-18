# Odoo SCB Bridge — Antigravity Plugin

เชื่อมต่อ **Antigravity (AI)** เข้ากับ **Odoo SCB Bridge** บน Windows Server 2022 ผ่าน **Tailscale + Embedded Remote MCP** อย่างปลอดภัย พร้อม **แผงตั้งค่า UI (MCP App Panel)** ฝังในตัวแอป Antigravity โดยตรง (ไม่ต้องแก้ไฟล์ JSON เอง และไม่ส่ง Token ผ่านแชต AI)

---

## ข้อกำหนดเบื้องต้น
- เครื่องที่ใช้งาน Antigravity มี **Node.js 18+** (สำหรับรัน `mcp-proxy.mjs`)
- ติดตั้งและล็อกอิน **Tailscale** บัญชีเดียวกันทั้งบนเครื่อง Server และเครื่องที่ใช้งาน Antigravity (ยกเว้นกรณีทดสอบในเครื่องเดียวกันด้วย `127.0.0.1`)

---

## วิธีติดตั้ง Plugin ลงใน Antigravity

คัดลอกไฟล์ Runtime ของ Plugin ไปวางที่ `%USERPROFILE%\.gemini\config\plugins\odoo-scb-bridge\` (ห้ามซ้อนโฟลเดอร์) โดยรัน PowerShell จากโฟลเดอร์รากของโปรเจกต์:

```powershell
$src = ".\plugins\odoo-scb-bridge"
$dst = "$env:USERPROFILE\.gemini\config\plugins\odoo-scb-bridge"
New-Item -ItemType Directory -Path $dst -Force | Out-Null
foreach ($f in @("mcp-proxy.mjs","setup-app.html","mcp_config.json","plugin.json","README.md")) {
  Copy-Item -Path (Join-Path $src $f) -Destination $dst -Force
}
foreach ($d in @("assets","rules","skills")) {
  Copy-Item -Path (Join-Path $src $d) -Destination $dst -Recurse -Force
}
```

> หากต้องการแก้ไขหน้า UI ของแผงตั้งค่า (`ui-src/app.js`) ให้รัน `npm --prefix plugins\odoo-scb-bridge\ui-src install` และ `npm --prefix plugins\odoo-scb-bridge\ui-src run build` เพื่อสร้าง `setup-app.html` ใหม่ก่อนคัดลอก

จากนั้นใน **Antigravity**:
1. เปิดหน้า **Customizations / Plugins** → เลือก **Odoo SCB Bridge** → สลับสวิตช์เป็น **Enabled**
2. ตรวจสอบที่แท็บ **MCP** ว่า `odoo-scb-bridge-mcp` แสดงไฟสีเขียว (**`6 tools enabled`**)

---

## วิธีตั้งค่าและเชื่อมต่อใช้งาน

### 1. บนเครื่อง Server (Odoo SCB Bridge Monitor)
1. ไปที่ **ตั้งค่า (Settings) → AI / Remote MCP Server & Token Manager**
2. กดปุ่ม **"ใช้ Tailscale IP: 100.x.y.z:9528"** (หรือใช้ `127.0.0.1:9528` สำหรับทดสอบในเครื่องเดียวกัน)
3. ติ๊ก **"เปิดใช้งาน Embedded MCP Server"** → กด **บันทึกและเริ่ม/หยุด MCP Server** จนป้ายด้านบนเป็นสีเขียว **`RUNNING`**
4. กด **"สร้าง Token ใหม่"** (ตั้งชื่ออุปกรณ์ เช่น `Laptop Antigravity` และเลือกสิทธิ์ `Read-Only` หรือ `Read + Actions`) → คัดลอก **Bearer Token** เก็บไว้

### 2. ในแอป Antigravity (เชื่อมต่อผ่าน MCP App Panel)
เปิดแผงตั้งค่า **Odoo SCB Bridge** ได้จาก **3 ช่องทาง**:
- **แถบ Sidebar ด้านซ้าย** ของ Antigravity → คลิก **Odoo SCB Bridge**
- **ปุ่ม `+` ที่ Side Pane ด้านขวา** → เลือก **Odoo SCB Bridge**
- **ในแชต** → กดพรอมต์แนะนำ **"ตั้งค่าเชื่อมต่อ Odoo SCB Bridge (เปิดหน้ากรอก IP และ Token)"** หรือพิมพ์บอก AI ให้เปิดหน้าตั้งค่า

เมื่อแผงตั้งค่าเปิดขึ้นมา:
1. กรอก **Server Tailscale IP หรือ URL** (ใส่แค่ IP เช่น `100.x.y.z` หรือ `127.0.0.1` ระบบจะเติม `:9528/mcp` ให้อัตโนมัติ)
2. วาง **MCP Bearer Token** ที่คัดลอกจาก Monitor App
3. กด **"ทดสอบและเชื่อมต่อ (Test & Connect)"**
   - ระบบจะทดสอบเชื่อมต่อจริงทันที, บันทึกลงเครื่องแบบสิทธิ์เฉพาะผู้ใช้ (`~/.gemini/odoo-scb-bridge-mcp.json`), และโหลดเครื่องมือทั้งหมด **23 Tools** ให้ AI พร้อมใช้งานทันที
   - สามารถกด **"ทดสอบอีกครั้ง"** หรือ **"ตัดการเชื่อมต่อ"** ได้ทุกเมื่อจากแผงนี้

---

## ตัวอย่างคำสั่งที่เรียกใช้ผ่าน AI ได้
- *"เช็กสถานะ Odoo SCB Bridge, SFTP, และ Java/SCBBCMHash บน Server ให้ที"*
- *"ตรวจสอบ Audit Logs ล่าสุดว่ามีไฟล์ไหนส่งไป SCB ไม่ผ่าน หรือติด WAITING_CONTROL ไหม"*
- *"ดู Log ของ Outbound Job #1 ว่าทำไมส่งไฟล์ไม่ผ่าน"*
- *"ทดสอบการเชื่อมต่อ SCB sFTP ของ Outbound Job ทั้งหมดให้ที"*
- *"ดูว่ามี IP ไหนถูกล็อกจากการ login SFTP ผิดบ้าง"* (และสั่งปลดบล็อกได้เมื่อใช้ Token แบบ `Read + Actions` และผู้ใช้ยืนยัน)

---

## ความปลอดภัยและประวัติการใช้งาน (MCP Audit Logs)
- **Token ไม่ผ่านโมเดล AI:** การบันทึกและทดสอบ Token ทำงานผ่าน App-Only Tools (`visibility: ["app"]`) ระหว่างหน้า UI กับ Proxy โดยตรง
- **ไม่เปิดช่องทางแก้ไขเรื่องสำคัญ:** เปลี่ยนรหัสผ่าน, เพิ่ม/ลบ Token, ถอด License, และ Seed ฐานข้อมูล ทำได้เฉพาะในหน้าจอ Monitor App บนเครื่อง Server เท่านั้น
- **ซ่อน Secret อัตโนมัติ:** Password, SSH Private Key, และ PGP Private Key จะไม่ถูกส่งออกทาง MCP
- **ล็อกวง IP & Brute-Force:** อนุญาตเฉพาะ Loopback และวง Tailscale (`100.64.0.0/10`) และล็อก IP อัตโนมัติ 15 นาทีหากใส่ Token ผิด 5 ครั้ง
- **ตรวจสอบย้อนหลังแยกตาม Token:** ใน Monitor App สามารถ **คลิกที่ชื่อ Token** ในตารางเพื่อดูประวัติการเชื่อมต่อและทุกคำสั่งที่ AI เรียกใช้งาน (`MCP_CONNECT`, `MCP_TOOL`, `MCP_ACTION`, `MCP_AUTH`) ได้ละเอียดทุกบรรทัด
