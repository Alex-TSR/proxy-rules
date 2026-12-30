# proxy-rules

公开、零凭据的个人增量代理规则集（Mihomo / OpenClash `format: text`）。

**本仓库只存放纯公开域名、公开 ASN 与官方公布网段，不包含任何私人 VPS IP、域名、订阅地址、密钥或内网信息。**

## 规则清单

| 文件 | Behavior | 用途 |
| --- | --- | --- |
| `rules/quic-block-domains.txt` | `domain` | AI / Google / YouTube 定向 QUIC（UDP 443）拦截清单（25 个域名，`+.domain`） |
| `rules/ai-extra.list` | `classical` | Claude / OpenAI / Cursor / Gemini / AI 登录支付验证补丁 |
| `rules/google-ai.list` | `classical` | Google 主域与静态资源收口至 AI 策略组（放在 `stream` 之后、`scholar.google.com` 之后） |
| `rules/download-models.list` | `classical` | 模型权重与 Google 软件更新下载分流 |
| `rules/scholar-extra.list` | `classical` | 学术科研补充域名 |
| `rules/reject-pcdn.list` | `classical` | B 站 PCDN / MCDN 屏蔽规则 |

## OpenClash / Mihomo `rule-providers` 示例

```yaml
rule-providers:
  tsr_quic_block:
    type: http
    behavior: domain
    format: text
    url: https://raw.githubusercontent.com/Alex-TSR/proxy-rules/main/rules/quic-block-domains.txt
    path: ./rule_provider/tsr_quic_block.txt
    interval: 86400
    proxy: "✈️ 节点选择"
```

## 校验

```bash
git config core.hooksPath .githooks
python3 tools/validate-rules.py
```
