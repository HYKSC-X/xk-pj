## 供应链与 CI/CD

命中信号：依赖投毒、typosquatting、Actions 注入、runner 滥用、构建产物篡改、镜像投毒。

### 依赖投毒

- typosquatting：与热门包差一个字符的名字（`reqeusts` / `expresss`），发布时带 postinstall 脚本。
- 依赖混淆：把内部私有包名在内网可解析前先占公网同名包，`npm publish` 后内网构建会拉到公网的版本。
- package.json 里的钩子面：

```json
{ "scripts": { "postinstall": "node ./scripts/setup.js" } }
```

- 检查已装依赖里的钩子：`npm ls --all --json | jq -r 'paths[] | .[]' 2>/dev/null` 之后对每个包的 `package.json` 搜 `preinstall|postinstall|prepare`。

### Actions 注入

- 表达式注入：把不可信输入放进 `run:`，用 `${{ }}` 直接插值就会变成 shell。
- `pull_request_target` 事件 + checkout PR 代码 = 直接用仓库 token 跑攻击者代码。
- 自托管 runner：`actions-runner/_diag/*.log` 里有注册 token 残留。

```yaml
# 危险写法
- run: echo "${{ github.event.issue.title }}"
# 安全写法
- run: echo "$TITLE"
  env: { TITLE: "${{ github.event.issue.title }}" }
```

### 凭证窃取面

```bash
env | grep -Ei "token|aws_|github_|npm_|docker_"
cat ~/.docker/config.json
cat ~/.npmrc
cat ~/.git-credentials
```

### 产物篡改

构建机缓存与制品库是中间人位置：改产物不需要改源码。检查 `sha256` 与签名链，没签名的制品等于没校验。

### 防御面（写报告时一起给）

最小化 token 权限（`permissions: contents: read`）、pin action 到 commit sha、`pull_request` 而非 `pull_request_target`、禁用 `pull_request_target` 下的 `checkout`。
