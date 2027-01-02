# WebSSH

运行在 Cloudflare Workers 上的自托管 WebSSH：浏览器里管理多台 VPS，终端 + 在线 SFTP 文件管理与编辑，凭据存放在端到端加密的保险库里。登录路径：**Passkey 直接登录**（一按解锁），或**主密码 + 第二重验证**（Passkey / TOTP / 二验恢复码三选一）。

只做核心三件：**安全（保险库+登录验证）、SSH 终端、在线 SFTP**。没有进程/网络监控面板，没有页内多会话标签——多开就开浏览器新标签页，解锁状态在标签页间共享。

## 功能

- **保险库**：主机列表（别名、分组、置顶、备注）与密码/私钥整体加密存放在服务器端，服务器只有密文。换任何机器打开页面即可解锁，不再依赖浏览器本地存储。
- **登录**：Passkey 直接登录（指纹/面容一按解锁，不用输主密码和 TOTP，保管方需支持 PRF），或主密码（/主密码恢复密钥）+ 第二重验证三选一：**Passkey**（标准断言，Bitwarden 等不支持 PRF 的保管方也能用）、TOTP、一次性二验恢复码。TOTP 禁用时二验只剩 Passkey / 二验恢复码。验证通过服务器才发放保险库密文并建立登录会话；全部 API（含 SSH 会话创建）都要登录会话，未登录者不能拿你的 Worker 当 SSH 跳板。
- **主题**：深色/浅色可切换，默认跟随系统，终端与编辑器同步变色。
- **锁定即退出登录**：手动锁定、空闲自动锁定、关掉全部标签页、关闭浏览器，都会退出登录并断开终端；下次进入必须完整登录（Passkey 直接登录，或主密码/主密码恢复密钥 + Passkey/TOTP/二验恢复码）。**只输主密码永远不能解锁**——哪怕浏览器恢复了旧会话 cookie，新页面也会先注销旧会话再要求完整登录，服务器也只在二验通过后 15 分钟内发放保险库密文。同一浏览器多标签页共享解锁照常：一个标签已解锁时新标签直接进入，任一标签锁定则全部锁定退出。服务端会话记录另有 12 小时上限兜底。
- **SSH 终端**：自写 SSH 2.0 客户端（curve25519 密钥交换、AES-GCM 加密、主机指纹确认后才发送凭据），支持密码与 Ed25519/RSA/ECDSA 私钥登录，xterm.js 终端，初始命令。
- **在线 SFTP**：目录浏览、上传/下载（进度、覆盖确认、原子替换）、新建文件/文件夹、重命名、删除；单击文本文件用 CodeMirror 编辑，Ctrl/Cmd+S 保存，保存前检测外部改动冲突，保存后恢复原文件权限；符号链接、二进制、超过 2MiB 的文件拒绝编辑并说明原因。
- **主机管理**：搜索、分组、置顶、新标签页打开、JSON 批量导入、保险库加密导出/导入。
- **SSRF 防护**：目标域名经 DNS-over-HTTPS 解析，全部地址须为公网 IP 才连接已验证地址；私网/保留地址与 25 端口被拦截。

## 安全模型与边界

- 主密码只在浏览器本地用 PBKDF2-SHA256（600000 次迭代）派生密钥，永不发送到服务器；保险库密钥随机生成、被主密码派生密钥以 AES-256-GCM 包裹，整库再以保险库密钥加密。服务器被拖库也只有密文，强度取决于主密码强度——请用长口令。
- Passkey 直接登录用 WebAuthn **PRF 扩展**：认证器内部派生的秘密只在浏览器本地经 HKDF 派生密钥、解开保险库密钥的另一份包裹副本，服务器只存盐（非秘密）与包裹结果，无法自行解密，零知识不破。Passkey 可保存在 iCloud 钥匙串、Bitwarden 等同步型密码管理器里跨设备使用。直接登录前提是保管方支持 PRF（各家支持情况不一，Bitwarden 目前不给 PRF）；注册时会实测，不支持 PRF 的自动存为**二验 Passkey**（主密码 + Passkey 登录，标准断言即可），不会存一把用不了的 Passkey。改主密码不换保险库密钥，已注册 Passkey 的直接登录不受影响。
- 主密码忘了无法找回。首次设置会生成**主密码恢复密钥**（包裹保险库密钥的第二份副本）和 8 个**一次性二验恢复码**（替代 TOTP、与主密码/主密码恢复密钥配合），请存入密码管理器。主密码、主密码恢复密钥与 Passkey 全丢，保险库数据不可恢复，只能重置部署重新初始化。
- 各登录路径强度相当：Passkey 是「持有保管方 + 指纹/面容」且防钓鱼；主密码是知识因子，所以必须再配第二重验证。TOTP 6 位码可被实时钓鱼，是较弱一环；Passkey 二验同样防钓鱼。用顺后可在设置里禁用 TOTP，日常用 Passkey 直接登录或主密码 + Passkey，二验恢复码兜底。
- TOTP 密钥在服务器端以 `AUTH_SECRET` 派生密钥加密存放。`AUTH_SECRET` 须部署者自己填一段长随机字符串，Cloudflare 一键部署页不会自动生成；若留空未设置，程序会兜底自动生成并存入数据库（此时数据库整体泄漏即可绕过 TOTP，只剩主密码一层），所以**务必填写**。
- 本项目不依赖 Cloudflare Access，自带登录门禁。但如果 Cloudflare 账号被盗，攻击者可以篡改部署的前端代码，在你下次解锁时窃取主密码——请给 Cloudflare 账号开启二次验证。
- 浏览器已解锁期间被恶意软件控制、或终端连接时私钥在 Worker 内存中短暂存在，属于 WebSSH 形态的固有风险。建议给 WebSSH 专用一把新 SSH 密钥（与日常密钥分开），出事时删掉服务器上的公钥即可全作废。
- Passkey 绑定域名：更换部署域名后需要重新注册 Passkey（TOTP 不受影响）。

## 部署

### 方式一：一键部署（推荐）

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/ahua80-arch/webssh)

点击按钮，Cloudflare 会把本仓库克隆到你的 GitHub 账号、自动创建 Durable Object 等资源并部署；设置页面会提示两个机密：`AUTH_SECRET` 必填，填一段长随机字符串（可用密码管理器生成），之后不要更换；`SETUP_TOKEN` 可选，不填留空，填了的话首次向导会要求输入同一串。部署完成后**立即**打开 Worker 地址完成首次设置向导（设主密码、绑定 TOTP、可选注册 Passkey、保存二验恢复码与主密码恢复密钥），防止他人抢先初始化。

### 方式二：Workers Builds 手动连接 GitHub

1. Fork 或克隆本仓库到自己的 GitHub 账号。
2. Cloudflare 控制台 → Workers 和 Pages → 创建应用程序 → 连接 GitHub，选择本仓库。
3. 构建命令填 `npm run build:web`，部署命令填 `npx wrangler deploy`。
4. 在 Worker 的设置 → 变量和机密中添加：
   - `AUTH_SECRET`（机密）：一段长随机字符串，用于加密 TOTP 密钥。
   - `SETUP_TOKEN`（机密，可选但推荐）：首次初始化口令，防止部署后被他人抢先初始化。
5. 部署完成后**立即**打开 Worker 地址完成首次设置向导（设主密码、绑定 TOTP、可选注册 Passkey、保存二验恢复码与主密码恢复密钥）。在初始化完成前，任何能访问该地址的人都可能抢先初始化——这正是 `SETUP_TOKEN` 的用途。
6. 可选：绑定自定义域名。绑定后建议在 `wrangler.toml` 中把 `workers_dev` 改为 `false` 关闭 workers.dev 入口。

### 方式三：本地 Wrangler

```bash
npm install
npx wrangler secret put AUTH_SECRET
npx wrangler secret put SETUP_TOKEN   # 可选
npm run deploy
```

## 从旧版本升级（Passkey 迁移）

旧版本注册的无 PRF Passkey 更新后**直接可作第二重验证**（主密码 + Passkey 登录），不用重注册；只是不能一按直接登录。想启用直接登录：

1. 更新部署后，先用主密码 + Passkey/TOTP 登录解锁。
2. 打开设置 → Passkey，标「可作二验」的点旁边的「启用直接登录」。
3. 按提示在钥匙串/密码管理器里重新注册一把 Passkey（需要保管方支持 PRF，如 iCloud 钥匙串；Bitwarden 不支持 PRF，会提示并存为二验 Passkey）。
4. 成功后可选择删除旧 Passkey 记录。之后锁屏即可用 Passkey 一按直接登录。

## 本地开发

```bash
npm install
cp .dev.vars.example .dev.vars   # 按需填 AUTH_SECRET / SETUP_TOKEN
npm run dev                      # 构建前端并启动 wrangler dev，http://localhost:8787
```

前端热更新（两个终端）：

```bash
npm run dev          # 终端 1：Worker
npm run dev:web      # 终端 2：Vite，http://localhost:5173，/api 代理到 8787
```

注意：本地开发时 Passkey 的 rpId 为 localhost，与生产域名互不通用；SSH 目标仍须是公网地址。

## 常用命令

| 命令 | 作用 |
| --- | --- |
| `npm run dev` | 本地运行 Worker + 前端 |
| `npm run build:web` | 构建前端到 `dist/` |
| `npm run typecheck` | 检查 Worker 与前端 TypeScript |
| `npm run test` | 单元测试 |
| `npm run check` | typecheck + test + 构建 + wrangler dry-run |
| `npm run deploy` | 构建并部署 |

## 架构

```text
浏览器（xterm.js / CodeMirror）
  │  HTTPS：认证、保险库密文、会话票据
  │  WSS：终端一条、SFTP 一条（一次性 attach token）
  ▼
Cloudflare Worker（同源检查、安全头、登录门禁、静态资源）
  ├─ VaultDO（单例，SQLite）：账号、TOTP/Passkey、会话、保险库密文、审计日志
  └─ SSHSessionDO（每会话一个）：TCP Socket 直连 SSH 服务器，
       自写 SSH 2.0 客户端（KEX/认证/通道）+ SFTP v3 客户端
  ▼
公网 SSH 服务器
```

## 限制

- 只能连接公网 IP 或解析结果全部为公网地址的域名；不支持 25 端口。
- 私钥仅支持未加密的 OpenSSH 格式（Ed25519/RSA/ECDSA）；不支持 SSH Agent、跳板机（ProxyJump）、端口转发、SCP。
- 文件上传/下载单文件上限 64MiB；在线编辑上限 2MiB；目录删除仅支持空目录。
- 单用户设计：一个保险库、一套登录凭据。
- Passkey 直接登录要求浏览器与 Passkey 保管方支持 WebAuthn PRF 扩展；不支持时该 Passkey 自动作第二重验证（主密码 + Passkey），或用 TOTP。
