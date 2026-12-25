# Windows SoulAuth 与完整唤醒

总装顺序及材料归属见并列 [SoulSeedOS 完整部署说明](../../../SoulSeedOS/deploy/wake/README.md)。本仓只负责身份服务及其 canonical Node 传输，不创建 Node、AI、Usage 或好友事实。

## 本机私有配置

把 `auth.example.json` 复制为仓库外的 `C:/wake-private/config/auth.json`，填 namespace、database、受限 DB user、真实 instance ID、SMTP host/from 和已批准的地址。脚本使用并列 OS 中的统一小型启动器，避免各仓各自解释秘密文件。需要 Python 3.10+；`SourceRoot` 指六仓的共同父目录。

从原受控初始化/密钥配置流程取得稳定的 JWT secret、OIDC RSA 私钥、audit integrity key、MFA encryption key 和受限数据库密码，分别存入模板列明的私有文件。具体编码/长度以 `src/config.rs` 原校验为准，不能填演示字符串。保留原密钥，不在重启时换新。`.env.example` 仍是完整变量参考；需要可选 SMTP/OAuth 配置时只把本服务支持的变量加入私有 JSON，凭据走 `file_values`。日志不得包含这些文件正文。

Windows Node 注册使用已有 `src/services/canonical_node_port.rs` 合同：

```json
{
  "contract": "soulauth.canonical-node-registration.v2",
  "endpoint": "\\\\.\\pipe\\soulauth-canonical-REQUIRED_INSTALLATION",
  "node_ref": "REQUIRED_ACTUAL_NODE_REF_ID",
  "credential_file": "C:/wake-private/secrets/canonical-node.key"
}
```

此例故意不可用。使用 OS 的 `prepare-canonical-config.py` 从实际 Node ref、已配置的共享传输凭据和本机 pipe 名生成配置；两端引用同一个文件，也可以分别引用内容等价、路径适合各自部署账号的文件。仅允许部署服务身份读密钥；不要提交或输出密钥字节。配置不会伪造 OneSoul/CanonicalSource 原件，真实登记由 Node 验证并签署后交原 Identity Writer。

SoulAuth 注册的实际 OIDC issuer、客户端 audience、redirect URI、JWKS 路由和 TLS 信任必须同时反映到 Node 和 App。JWKS 原路由为 `/api/oidc/jwks`；本机 TLS 终结地址与 issuer 地址可以不同，但必须由原配置/证书验证通过。不要把测试 CA、凭据或原用户 token 提交仓库，也不要关闭 Node 证书核验。

## 数据库与启动

App/Auth 与 OS 数据库存储/版本相互独立。选择已审核版本的 `surreal.exe` 和原持久卷；首次建库、迁移及服务角色仍按仓库原 [部署说明](../../README.md) 与 [.env.example](../../.env.example) 完成。`Start-Database.ps1` 不创建角色、不迁移或删除数据、不改变版本。

```powershell
$src = 'C:/wake-source'
$private = 'C:/wake-private'
# 数据库维护凭据通过本机文件进入该子进程环境，不放到命令参数。
# 新库第一次启动由维护方按原部署过程安装；应用长期使用受限账号。
& "$src/SoulAuth/deploy/wake/Start-Database.ps1" `
  -Executable 'C:/tools/surreal-3.3.0/surreal.exe' -Bind '127.0.0.1:18001' `
  -StoreUri 'surrealkv:C:/wake-private/databases/auth' `
  -UserFile "$private/secrets/database-service-user.txt" `
  -PasswordFile "$private/secrets/database-service-password.txt"
# 在另一终端，数据库就绪后运行身份服务。
& "$src/SoulAuth/deploy/wake/Start-auth.ps1" `
  -SourceRoot $src -DeploymentRoot $private -Config "$private/config/auth.json"
```

同一数据库服务可以为 App 提供独立 namespace/database 与受限用户；如选择不同进程，使用不同 bind、store 和服务凭据。OS 的 4.x 服务可复用这个启动脚本，但必须显式选该版本二进制及它自己的卷/凭据；不能把 3.x 卷直接交给 4.x。使用额外维护终端时，不要把 DB 维护环境变量留到应用环境。

服务脚本只启动已构建的 `soulauth.exe`，不构建、不运行测试、不创建管理员、不操作登录账号。`-CheckOnly` 只检查本机配置文件；实际 canonical 出生登记必须通过原业务流程读回。重启保留数据库、JWT/OIDC/传输密钥、instance ID 和原绑定；不通过更换身份解决未知结果。
