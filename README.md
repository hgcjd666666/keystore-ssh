# KeystoreSSH

私钥保存在手机的 Android Keystore 里（需要有效的 TEE），电脑需要连接服务器的时候，向手机请求签名

## 结构

```
电脑                                     手机
────                                     ────
ssh ──> phone-agent.py ─┐
                        ├── TCP 7022 ──> ksv-agent（root，模块开机自启）
KsvApkSigner ───────────┘                     │
                                              │ am start + 回传 socket
                                              ▼
                                       KeystoreSSH app（Keystore + 指纹）
```

- `ksv-agent` 跑两套协议：OpenSSH 的 agent 协议（给 ssh 用）和 KSV 帧协议（给 APK 签名、取证书用）。
  两套都碰不到私钥——需要签名时它把 app 拉起来，让 app 自己解
- 两条通道的报文格式见 [PROTOCOL.md](PROTOCOL.md)
- app 用 `BiometricPrompt` 进行生物识别，授权后去用私钥签名
- 签名前会用 hostbound 里的 hostkey 校验服务器身份，对不上就拒绝，防止中间人攻击

## 安装

### 1. 手机装 app

`keystore-ssh-0.3.3.apk`（release 未签名，需由发布者用手机证书签名）或 `keystore-ssh-0.3.3-debug.apk`，打开后生成密钥，或者导入已有密钥。旧版 vault 不迁移，请在新版重新导入两把密钥。

### 2. 手机装模块（需要 root）

`keystore-ssh-v0.3.3.zip`，在 Magisk / KernelSU 里安装。开机服务会自动启动 `ksv-agent`。模块详情页不带参数点击 Action 按钮即可切换启停，PID 保存在模块目录。

### 3. 电脑装桥接

```bash
git clone https://github.com/hgcjd666666/keystore-ssh
cd keystore-ssh/pc
./install.sh
```

## 使用

```bash
export SSH_AUTH_SOCK=$HOME/.ssh/phone-agent.sock
ssh root@你的服务器
```

手机弹指纹，按了就进去。

常驻的话写进 `~/.ssh/config`：

```
Host *
    IdentityAgent ~/.ssh/phone-agent.sock
```

## APK 签名

同一个 agent 兼做 APK v2 签名的转发：私钥还在手机 Keystore 里，电脑只把待签的 signed data 发过去，
签名拿回来自己拼 v2 块。手机上先把 pk8 和证书导入进去（App 里「导入 APK 证书」）。

```bash
# 用打好的可执行 jar（apksig 已经塞进去了，单文件即可跑）
java -jar dist/ksv-signer.jar \
     --in 原.apk --out 签好的.apk \
     --agent 192.168.2.2:7022 --agent-key ArmPro
```

想自己编译：

```bash
cd pc
JAR=$(ls "$ANDROID_HOME"/build-tools/*/lib/apksigner.jar | tail -1)
javac -cp "$JAR" -d out KsvProto.java KsvApkSigner.java
java -cp "out:$JAR" ksv.KsvApkSigner --in 原.apk --out 签好的.apk --agent 192.168.2.2:7022 --agent-key ArmPro
```

不给 `--cert` 时先向手机要证书链——证书是公开信息，这一步不弹指纹；签名那一步才要。

签名前可以先列出手机上的 APK 证书条目（只读公开信息，不弹指纹，不经过 App/TEE）：

```bash
java -cp "out:$JAR" ksv.KsvApkSigner --list-apk --agent 192.168.2.2:7022
```

输出每条的 `id`、`label`、签名算法、证书 subject、SHA-256 指纹和证书张数；
`--agent-key` 直接填这里的 `id` 即可。

只做 v2：v1 明确不支持（`--min-sdk` 低于 24 直接报错），v3/v4 也不签。
`--agent-key` 填手机上的条目 id 或 label。

失败时按 status 区分原因：EDENIED 是没按指纹，ENOKEY 是 keyref 写错，ETIMEOUT 是手机没响应。

## 多把密钥

agent 里可以放多把。ssh 先从手机拿到公钥列表，再逐把向服务器探测，服务器认可哪把就用哪把签名（这个机制真好用）

`phone-agent.py` 还有几个不依赖 `SSH_AUTH_SOCK` 的小命令：

```bash
python3 pc/phone-agent.py list      --host auto    # 列手机上的公钥
python3 pc/phone-agent.py export    dsh --host auto # 导出某把公钥
python3 pc/phone-agent.py check     --host auto    # 测试连接
python3 pc/phone-agent.py discover                  # 找局域网里的手机
```

## 构建

```bash
./build.sh debug     # 调试包
./build.sh release   # 正式包（R8）
./build.sh agent     # 只编 C agent（aarch64）
./build.sh module    # 打 Magisk/KernelSU 模块 zip
```

需要 `JAVA_HOME`、`ANDROID_HOME`、`GRADLE`；编 agent 还要 NDK。

## 安全边界

- 私钥由 TEE 里的 KEK 加密，`setUserAuthenticationRequired`，每次使用都要指纹，没有设计导出功能
- agent 只转发协议，被攻破也拿不到私钥，密钥在 TEE 里（你要 root 装模块当我没说，但 teesimulator 在我手机上不会影响 TEE，还能正常使用 TEE）
- 就算有arp欺骗也会让你签名（你连没连ssh你不知道？！）
- 公钥会在探测阶段发给服务器看，这是openssh本身的机制

## 目录

```
app/        Android app（Compose UI、Keystore 密钥库、签名 Activity、KsvFrame.kt）
agent/      ksv-agent.c，root 侧网关：SSH agent 协议 + KSV 帧协议（纯 C）
pc/         phone-agent.py + install.sh（SSH 桥接）、KsvApkSigner.java + KsvProto.java（APK 签名器）
magisk/     Magisk / KernelSU 模块骨架
PROTOCOL.md 三端通信协议（KSV 帧 v1）
```
