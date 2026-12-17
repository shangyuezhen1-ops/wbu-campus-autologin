# WBU Campus Auto-Login（武汉商学院校园网无窗自动登录与断网秒连守护工具）

![Platform: Windows 10/11](https://img.shields.io/badge/Platform-Windows%2010%2F11-0078D6)
![Python: 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776AB)
![Dependencies: Zero](https://img.shields.io/badge/Dependencies-Zero%20(Stdlib%20Only)-2EA043)
![License: MIT](https://img.shields.io/badge/License-MIT-blue)

面向**武汉商学院（Wuhan Business University, WBU）** `sw.wbu.edu.cn` 认证门户的 Windows 零依赖后台守护工具。  
无需安装第三方 Python 库，全程无黑框静默运行，支持开机自启、断网/重连/休眠唤醒秒级自动重登，并原生绕过 FlClash / Clash / Mihomo TUN 虚拟网卡与假 IP 劫持。

---

## 核心特性

- **零第三方依赖**：纯 Python 标准库 + Win32 原生 API（`ctypes`），装好 Python 3.11+ 即可运行，无需 `pip install requests`。
- **真正无窗静默运行**：
  - 通过 `pythonw.exe` 直接拉起 [wbu_autologin.pyw](wbu_autologin.pyw)，杜绝 `.cmd` 黑框闪烁；
  - 一键注册当前用户 **Windows 计划任务**实现开机自启（无需管理员权限、已关闭默认 72 小时自动终止限制、笔记本电池供电正常运行），若受策略限制则自动回退到 `HKCU\...\Run`。
- **断网后立刻重连（事件驱动 + 轻量巡检双保险）**：
  - 守护进程启动时自动将本机已保存的 `WHSXY*` 校园 Wi-Fi（如 `WHSXY-5G`、`WHSXY` 等）设为 Windows 自动连接（`connectionmode=auto`），若开机时尚未连接任何物理网卡还会静默发起连接，防止曾点过“断开连接”导致开机必须手动点 Wi-Fi（绝不打断已连接的家庭 Wi-Fi 或有线网）；
  - 挂接 Windows `NotifyAddrChange` 异步网络事件与系统休眠唤醒检测（300 ms 防抖），Wi-Fi 重连、插拔网线、电脑合盖唤醒后瞬间触发重登；
  - 每隔 5 秒执行极轻量的物理网卡连通性检测，即使 Wi-Fi 未断但被校园网后台静默踢下线，也能在几秒内自动无感恢复。
- **完全免疫 FlClash / Clash / VPN 虚拟网卡**：
  - 进程内调用 Win32 `GetAdaptersAddresses` 自动筛选物理无线/有线网卡，自动过滤 FlClash、Clash、Mihomo、ZeroTier、Radmin VPN、Tailscale、WireGuard、蓝牙、虚拟机等虚拟接口；
  - 使用 Winsock `IP_UNICAST_IF` 将校内私有 DNS（`sw.wbu.edu.cn`）查询与门户 HTTP 请求强制钉死在物理网卡发出，**开着 TUN / Fake-IP 甚至全局代理也能稳定认证**。
- **凭证安全与防锁号熔断**：
  - 密码经 Windows 原生 **DPAPI**（`CryptProtectData`）按当前用户加密后保存在 `%LOCALAPPDATA%\WbuCampusAutoLogin\config.json`，不写明文、不进环境变量、不打印到日志；
  - 离校连普通 Wi-Fi 时无法经校内 DNS 解析到内网门户，绝不向外发送账号密码，且严禁跨源重定向携带凭证或 Cookie；
  - 完整适配学校门户状态码：密码错误/复杂度不足/强制改密/验证码触发自动熔断（避免连续失败 40 次触发验证码风控，修改配置后自动恢复）；设备数超限（`E20006`）与代理冷却（`found_proxy`）严格遵守冷却时长；仅在外网确认不通且运营商二次拨号失败或连续卡死时才触发重拨。

---

## 环境要求

- Windows 10 / 11
- Python 3.11 及以上（推荐 Python 3.13，需包含 `pythonw.exe`）

---

## 快速开始

1. 克隆或下载本仓库到本地目录：
   ```powershell
   git clone https://github.com/shangyuezhen1-ops/wbu-campus-autologin.git
   cd wbu-campus-autologin
   ```
2. 双击运行 [setup_wbu_autologin.cmd](setup_wbu_autologin.cmd)，或在终端运行：
   ```powershell
   python -m wbu_autologin.cli setup
   ```
3. 按向导提示操作：
   - 若当前已连校园网，向导会自动识别你在线的学号作为默认值（直接回车即可）；
   - 输入或右键粘贴校园网密码（控制台实时显示 `*` 星号保护，不展示明文）；
   - 运营商默认保持 `local` 即可（与学校网页门户隐藏下拉框默认行为一致；如账号确需手动指定可选 `cmcc` / `ctcc` / `cucc`）；
   - 确认安装开机无窗自启并立即启动后台守护。

---

## 常用命令

```powershell
# 只读诊断：检查物理网卡、校内 DNS 解析、外网 204、门户在线状态与后台守护（不发密码）
python -m wbu_autologin.cli status

# 手动执行一次在线检查与登录
python -m wbu_autologin.cli login

# 无窗启动 / 安全停止后台守护进程
python -m wbu_autologin.cli start
python -m wbu_autologin.cli stop

# 安装 / 卸载开机无窗自启（卸载时会同步安全停止后台守护）
python -m wbu_autologin.cli install-startup
python -m wbu_autologin.cli uninstall-startup
```

支持通过 `--config <路径>` 指定自定义配置文件位置（开机自启注册时会自动记住自定义路径）。

日志默认位于 `%LOCALAPPDATA%\WbuCampusAutoLogin\daemon.log`（自动轮转，单文件上限 1 MB，保留 3 份，绝不记录密码、Cookie 与令牌）。

---

## 项目结构

```text
wbu-campus-autologin/
├── wbu_autologin/
│   ├── __init__.py       # 共享数据类型与结果枚举
│   ├── net_win.py        # Win32 物理网卡枚举、IP_UNICAST_IF 直连 DNS/HTTP、网络变更监听
│   ├── config_store.py   # Windows DPAPI 加密配置与轮转日志
│   ├── portal.py         # 武汉商学院 sw.wbu.edu.cn 门户协议状态机与安全校验
│   ├── daemon.py         # 单实例互斥锁、跨进程停止事件、断网防抖退避与熔断守护
│   └── cli.py            # 交互配置向导、诊断命令、Windows 无窗计划任务安装器
├── tests/
│   ├── test_net_and_config.py
│   └── test_portal_and_daemon.py
├── wbu_autologin.pyw     # pythonw.exe 无窗守护入口
├── setup_wbu_autologin.cmd
├── LICENSE
└── README.md
```

---

## 运行单元测试

所有网络交互测试均使用本地回环模拟门户服务器，不依赖真实校园网环境：

```powershell
python -m unittest discover -s tests -v
```

---

## 常见问题

- **为什么我开着 FlClash / Clash TUN，别的脚本都报连不上 `sw.wbu.edu.cn`？**  
  `sw.wbu.edu.cn` 是纯校内私有 DNS 域名，公网 DNS 返回 `NXDOMAIN`。本工具通过 Winsock `IP_UNICAST_IF` 将 DNS 查询和 HTTP 连接绑定到物理无线/有线网卡直发，绕过虚拟 TUN 网卡与假 IP 池。
- **平时断网重连会弹窗吗？**  
  不会。后台由 `pythonw.exe` 运行 [wbu_autologin.pyw](wbu_autologin.pyw)，全程无窗口、无焦点抢占。
- **修改校园网密码后怎么办？**  
  重新运行 [setup_wbu_autologin.cmd](setup_wbu_autologin.cmd) 更新密码即可。后台守护进程会监测配置文件时间戳变化，自动解除旧密码触发的熔断并加载新配置，无需重启电脑。

---

## 致谢与协作署名

本项目由 **[@shangyuezhen1-ops](https://github.com/shangyuezhen1-ops)** 发起、提出需求并在武汉商学院真实校园网环境中完成验证；代码由 **Antigravity** 与 **OpenAI Codex** 联合设计、分工实现并完成双向交叉审查：

- **Antigravity**：实网门户协议与 FlClash 绕过调研、Win32 底层网络直连与事件监听（`net_win.py`）、DPAPI 安全配置存储（`config_store.py`）、CLI 与 Windows 无窗计划任务安装器（`cli.py` / `wbu_autologin.pyw`）及对应单元测试。
- **OpenAI Codex**：Win32 边界审查、门户协议状态机与安全防锁号逻辑（`portal.py`）、单实例跨进程守护循环（`daemon.py`）及本地模拟门户测试套件（`test_portal_and_daemon.py`）。

## 免责声明

本项目仅供个人在已获得授权的武汉商学院校园网账号上学习与自用，请遵守学校信息化管理规定，切勿用于未授权访问、批量登录或任何违规用途。

## License

[MIT](LICENSE)
