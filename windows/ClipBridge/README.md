# Windows 接收端（ClipBridge v2）

运行目标为 Windows 10 2004 或更新版本（需电脑蓝牙支持 BLE Peripheral Role）。

## 快速运行（推荐，无需 MSIX 证书）

直接运行发布目录中的程序：

```powershell
.\outputs\ClipBridge-win-x64\ClipBridge.exe
```

如需检测本机蓝牙硬件是否支持 BLE 外设广播，可在终端执行：

```powershell
.\outputs\ClipBridge-win-x64\ClipBridge.exe --probe
```

## 构建与测试

```powershell
# 运行安全协议单元测试（防冒充、防重放、防探测封锁、DPAPI、二维码）
dotnet test .\windows\ClipBridge.Tests\ClipBridge.Tests.csproj -c Release

# 发布免安装便携版（依赖本机 .NET 10 Desktop Runtime）
dotnet publish .\windows\ClipBridge\ClipBridge.csproj -c Release -r win-x64 -p:SelfContained=false -o .\outputs\ClipBridge-win-x64
```

## 安全功能说明

- 首次运行会自动生成 128-bit 离线配对密钥（通过 Windows DPAPI 加密存于 `%LOCALAPPDATA%\ClipBridge\config.json`），并派生该设备专属的随机化 BLE UUID，右侧界面显示离线二维码与配对码。
- 点击“重置密钥”可立即生成新密钥与新 BLE UUID，令旧手机配对即刻失效。
- 勾选“隐身按需模式”后，无操作 60 秒将自动停止 BLE 广播；需要传数据时点击主窗口或系统托盘菜单的“唤醒广播 60 秒”即可。
- 关闭主窗口默认最小化到系统托盘，右键托盘图标可快速隐身或彻底退出。
