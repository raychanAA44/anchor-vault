# Anchor Vault · WO-001 数据契约与 Mock 测试套件

> **交付说明**：本文件是 `WO-001` 的唯一数据事实源（Single Source of Truth）。  
> 请 Architect Agent 按以下三个文件路径直接落盘至代码仓库；落盘后，**Rust Core Agent** 与 **Svelte UX Agent** 可立即基于同一份契约与测试集并行开工。

- `schemas/graph.schema.json` — 严格图模型与冷热分离 JSON Schema（Draft 2020-12，兼容 V0.1 → V1.0）
- `schemas/fixtures/mock_vault_v01.json` — V0.1 前端手感和后端单测通用脱敏数据集（27 个节点、18 条交叉边，含 `OUT` 归档与防关联测试埋点）
- `schemas/fixtures/mock_import_sample.csv` — 用于测试 `WO-003` 与 `WO-007` 拖拽解析及 `OUT` 自动识别的标准样例表

---

## 1. 核心数据 Schema：`schemas/graph.schema.json`

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://anchor-vault.local/schemas/graph.schema.json",
  "title": "AnchorVaultGraphDocument",
  "description": "Anchor Vault 纯离线热图谱与冷资产索引契约（V0.1 核心 + V0.2~V1.0 向前兼容槽位）",
  "type": "object",
  "additionalProperties": false,
  "required": ["meta", "nodes", "edges"],
  "properties": {
    "meta": {
      "type": "object",
      "additionalProperties": false,
      "required": ["version", "vault_id", "updated_at", "cold_blobs_index"],
      "properties": {
        "version": {
          "type": "string",
          "const": "1.0"
        },
        "vault_id": {
          "type": "string",
          "minLength": 1
        },
        "updated_at": {
          "type": "integer",
          "description": "Unix 时间戳（秒）"
        },
        "cold_blobs_index": {
          "type": "object",
          "description": "冷资产分块索引（V0.1 默认为空对象，V0.5+ 存放登录态与 SSH 私钥指针）",
          "additionalProperties": {
            "$ref": "#/$defs/ColdBlobMeta"
          }
        }
      }
    },
    "nodes": {
      "type": "array",
      "items": {
        "$ref": "#/$defs/VaultNode"
      }
    },
    "edges": {
      "type": "array",
      "items": {
        "$ref": "#/$defs/VaultEdge"
      }
    }
  },
  "$defs": {
    "NodeType": {
      "type": "string",
      "enum": [
        "email",
        "phone",
        "card",
        "identity",
        "proxy",
        "server",
        "ssh_key",
        "person",
        "platform"
      ]
    },
    "AccountStatus": {
      "type": "string",
      "enum": ["active", "cooldown", "appealing", "out", "migrated"]
    },
    "ColdBlobMeta": {
      "type": "object",
      "additionalProperties": false,
      "required": ["kind", "size_bytes", "sha256", "updated_at"],
      "properties": {
        "kind": {
          "type": "string",
          "enum": ["session_json", "ssh_key"]
        },
        "size_bytes": {
          "type": "integer",
          "minimum": 0
        },
        "sha256": {
          "type": "string",
          "pattern": "^[a-f0-9]{64}$"
        },
        "updated_at": {
          "type": "integer"
        }
      }
    },
    "VaultNode": {
      "type": "object",
      "additionalProperties": false,
      "required": ["id", "type", "label", "alias_l0", "status", "attrs"],
      "properties": {
        "id": {
          "type": "string",
          "pattern": "^node_[a-z0-9_]+$"
        },
        "type": {
          "$ref": "#/$defs/NodeType"
        },
        "label": {
          "type": "string",
          "minLength": 1,
          "description": "人类可读主标识，如邮箱、脱敏卡尾号、平台名"
        },
        "alias_l0": {
          "type": "string",
          "minLength": 1,
          "description": "L0 级脱敏代号，用于防窥模式及零明文 AI 拓扑分析"
        },
        "status": {
          "$ref": "#/$defs/AccountStatus"
        },
        "isolation_group": {
          "type": ["string", "null"],
          "description": "防关联隔离组标签，跨组复用同卡/同手机/同网段将触发冲突雷达"
        },
        "region_tag": {
          "type": ["string", "null"],
          "description": "ISO 地区代码或自定义地区标签，如 US / JP / CN / DE"
        },
        "attrs": {
          "type": "object",
          "description": "动态非空扩展字段（严禁写入空字符串占位，遵循空白即隐藏）",
          "additionalProperties": {
            "type": "string",
            "minLength": 1
          }
        },
        "cold_ref": {
          "type": ["string", "null"],
          "description": "指向 meta.cold_blobs_index 的键名（如 SSH 私钥原文）"
        }
      }
    },
    "IncidentRecord": {
      "type": "object",
      "additionalProperties": false,
      "required": ["id", "opened_at", "trigger_tags"],
      "properties": {
        "id": { "type": "string" },
        "error_id": { "type": ["string", "null"] },
        "case_id": { "type": ["string", "null"] },
        "trigger_tags": {
          "type": "array",
          "items": { "type": "string" }
        },
        "opened_at": { "type": "integer" },
        "followup_due": { "type": ["integer", "null"] },
        "summary": { "type": ["string", "null"] }
      }
    },
    "RuntimeSecretRef": {
      "type": "object",
      "additionalProperties": false,
      "required": ["id", "kind", "name", "scopes"],
      "properties": {
        "id": { "type": "string" },
        "kind": {
          "type": "string",
          "enum": ["api_key", "mcp_token", "oauth", "webhook"]
        },
        "name": { "type": "string" },
        "scopes": {
          "type": "array",
          "items": { "type": "string" }
        },
        "secret_hint": {
          "type": ["string", "null"],
          "description": "仅用于界面展示的前后缀脱敏提示，如 sk-proj-***9a2f"
        },
        "local_paths": {
          "type": "array",
          "items": { "type": "string" }
        },
        "expires_at": { "type": ["string", "null"] }
      }
    },
    "SessionBinding": {
      "type": "object",
      "additionalProperties": false,
      "required": ["cold_blob_id", "env_lock", "captured_at"],
      "properties": {
        "cold_blob_id": { "type": "string" },
        "env_lock": {
          "type": "object",
          "additionalProperties": false,
          "required": ["proxy_node_id", "browser_profile"],
          "properties": {
            "proxy_node_id": { "type": ["string", "null"] },
            "ua_hash": { "type": ["string", "null"] },
            "browser_profile": { "type": "string" }
          }
        },
        "captured_at": { "type": "integer" },
        "expires_at": { "type": ["integer", "null"] }
      }
    },
    "VaultEdge": {
      "type": "object",
      "additionalProperties": false,
      "required": [
        "id",
        "source_hub_id",
        "platform_id",
        "linked_asset_ids",
        "status",
        "account_meta"
      ],
      "properties": {
        "id": {
          "type": "string",
          "pattern": "^edge_[a-z0-9_]+$"
        },
        "source_hub_id": {
          "type": "string",
          "description": "主轴资产节点 ID（通常为 email 或 phone）"
        },
        "platform_id": {
          "type": "string",
          "description": "对应平台节点 ID（type 必须为 platform）"
        },
        "linked_asset_ids": {
          "type": "array",
          "uniqueItems": true,
          "items": { "type": "string" },
          "description": "该平台账号互链的所有外围资产节点 ID（银行卡、辅助手机、使用者、代理、身份地址）"
        },
        "status": {
          "$ref": "#/$defs/AccountStatus"
        },
        "account_meta": {
          "type": "object",
          "additionalProperties": false,
          "properties": {
            "username": { "type": "string" },
            "registered_at": { "type": "string" },
            "common_ip": { "type": "string" },
            "kyc_status": { "type": "string" },
            "notes": { "type": "string" }
          }
        },
        "incidents": {
          "type": "array",
          "items": { "$ref": "#/$defs/IncidentRecord" }
        },
        "runtime_secrets": {
          "type": "array",
          "items": { "$ref": "#/$defs/RuntimeSecretRef" }
        },
        "session_binding": {
          "anyOf": [
            { "$ref": "#/$defs/SessionBinding" },
            { "type": "null" }
          ]
        }
      }
    }
  }
}
```

---

## 2. V0.1 通用 Mock 数据集：`schemas/fixtures/mock_vault_v01.json`

> **内置测试场景埋点**（方便 Svelte UX Agent 与 Judge Agent 直接验证）：
> 1. **主轴完整性**：包含 10 个邮箱（其中 2 个为 `out` 报废态，测试底部默认折叠沉底）、4 个平台（微软 / AWS / MUSE / GOOGLE）、3 个使用者、4 张银行卡、3 个手机号、2 个代理节点、1 个账单身份节点。
> 2. **4 跳链式瞬移验证**：点开 `rayyy@example.com` → 点击 `AWS` 单元格 → 点击关联胶囊 `Visa *4829` → 看到同一张卡也挂在 `raylay@example.com` 下 → 点击跳转至 `raylay@example.com`，再通过 `←` 逐级回退。
> 3. **异常状态与后续风控埋点**：`jinnan@example.com -> AWS` 为 `appealing` 状态（含 `incidents` 样本，且存在 `JP` 代理配 `US` 卡的地区漂移埋点，供 V0.2 冲突雷达直接触发）；`490515661-qq@example.com` 为 `cooldown` 状态。

```json
{
  "meta": {
    "version": "1.0",
    "vault_id": "vault-dev-v01-anchor",
    "updated_at": 1764192000,
    "cold_blobs_index": {}
  },
  "nodes": [
    {
      "id": "node_email_01",
      "type": "email",
      "label": "rayyy@example.com",
      "alias_l0": "Email_01",
      "status": "active",
      "isolation_group": "work_us",
      "region_tag": "US",
      "attrs": {
        "provider": "Google Workspace",
        "recovery_email": "wears-proton@example.com",
        "common_ip": "US-LA-Resi (198.51.100.24)",
        "2fa_method": "Hardware Key + TOTP"
      },
      "cold_ref": null
    },
    {
      "id": "node_email_02",
      "type": "email",
      "label": "wears-qq@example.com",
      "alias_l0": "Email_02",
      "status": "active",
      "isolation_group": "personal_cn",
      "region_tag": "CN",
      "attrs": {
        "provider": "QQ Mail",
        "common_ip": "CN-Shanghai"
      },
      "cold_ref": null
    },
    {
      "id": "node_email_03",
      "type": "email",
      "label": "raylay@example.com",
      "alias_l0": "Email_03",
      "status": "active",
      "isolation_group": "work_us",
      "region_tag": "US",
      "attrs": {
        "provider": "Gmail",
        "common_ip": "US-LA-Resi (198.51.100.24)"
      },
      "cold_ref": null
    },
    {
      "id": "node_email_04",
      "type": "email",
      "label": "jinnan@example.com",
      "alias_l0": "Email_04",
      "status": "active",
      "isolation_group": "team_jp",
      "region_tag": "JP",
      "attrs": {
        "provider": "Gmail",
        "common_ip": "JP-TYO-Static (203.0.113.88)",
        "notes": "团队日区投放与云服务账号"
      },
      "cold_ref": null
    },
    {
      "id": "node_email_05",
      "type": "email",
      "label": "wearsyourloveray@example.com",
      "alias_l0": "Email_05",
      "status": "active",
      "isolation_group": "personal_us",
      "region_tag": "US",
      "attrs": {
        "provider": "Gmail"
      },
      "cold_ref": null
    },
    {
      "id": "node_email_06",
      "type": "email",
      "label": "490515661-qq@example.com",
      "alias_l0": "Email_06",
      "status": "cooldown",
      "isolation_group": "personal_cn",
      "region_tag": "CN",
      "attrs": {
        "provider": "QQ Mail",
        "cooldown_reason": "频繁切换异地登录，冷却观察 7 天"
      },
      "cold_ref": null
    },
    {
      "id": "node_email_07",
      "type": "email",
      "label": "wears-fox@example.com",
      "alias_l0": "Email_07",
      "status": "active",
      "isolation_group": "work_eu",
      "region_tag": "DE",
      "attrs": {
        "provider": "Foxmail"
      },
      "cold_ref": null
    },
    {
      "id": "node_email_08",
      "type": "email",
      "label": "wears-proton@example.com",
      "alias_l0": "Email_08",
      "status": "active",
      "isolation_group": "privacy_ch",
      "region_tag": "CH",
      "attrs": {
        "provider": "Proton Mail",
        "role": "核心辅助恢复邮箱"
      },
      "cold_ref": null
    },
    {
      "id": "node_email_09",
      "type": "email",
      "label": "wearsyouloverray@example.com",
      "alias_l0": "Email_09_OUT",
      "status": "out",
      "isolation_group": "legacy_out",
      "region_tag": "US",
      "attrs": {
        "out_date": "2026-04-12",
        "out_reason": "关联旧机房 IP 触发风控，已弃用勿复用"
      },
      "cold_ref": null
    },
    {
      "id": "node_email_10",
      "type": "email",
      "label": "wearsyourlovework@example.com",
      "alias_l0": "Email_10_OUT",
      "status": "out",
      "isolation_group": "legacy_out",
      "region_tag": "US",
      "attrs": {
        "out_date": "2026-06-01",
        "out_reason": "已迁移至 rayyy@example.com"
      },
      "cold_ref": null
    },

    {
      "id": "node_plat_ms",
      "type": "platform",
      "label": "微软",
      "alias_l0": "Plat_Microsoft",
      "status": "active",
      "isolation_group": null,
      "region_tag": null,
      "attrs": {
        "domain": "account.microsoft.com"
      },
      "cold_ref": null
    },
    {
      "id": "node_plat_aws",
      "type": "platform",
      "label": "AWS",
      "alias_l0": "Plat_AWS",
      "status": "active",
      "isolation_group": null,
      "region_tag": null,
      "attrs": {
        "domain": "console.aws.amazon.com"
      },
      "cold_ref": null
    },
    {
      "id": "node_plat_muse",
      "type": "platform",
      "label": "MUSE",
      "alias_l0": "Plat_MUSE",
      "status": "active",
      "isolation_group": null,
      "region_tag": null,
      "attrs": {
        "category": "Creative / SaaS"
      },
      "cold_ref": null
    },
    {
      "id": "node_plat_google",
      "type": "platform",
      "label": "GOOGLE",
      "alias_l0": "Plat_Google",
      "status": "active",
      "isolation_group": null,
      "region_tag": null,
      "attrs": {
        "domain": "myaccount.google.com"
      },
      "cold_ref": null
    },

    {
      "id": "node_person_ray",
      "type": "person",
      "label": "Ray (本人)",
      "alias_l0": "User_A",
      "status": "active",
      "isolation_group": null,
      "region_tag": "US",
      "attrs": {
        "role": "Owner"
      },
      "cold_ref": null
    },
    {
      "id": "node_person_jinnan",
      "type": "person",
      "label": "Jinnan",
      "alias_l0": "User_B",
      "status": "active",
      "isolation_group": null,
      "region_tag": "JP",
      "attrs": {
        "role": "Ops Partner"
      },
      "cold_ref": null
    },
    {
      "id": "node_person_ops",
      "type": "person",
      "label": "Ops-02 (协作)",
      "alias_l0": "User_C",
      "status": "active",
      "isolation_group": null,
      "region_tag": "CN",
      "attrs": {
        "role": "Contractor"
      },
      "cold_ref": null
    },

    {
      "id": "node_card_01",
      "type": "card",
      "label": "Visa *4829 (Mercury)",
      "alias_l0": "Card_US_01",
      "status": "active",
      "isolation_group": "work_us",
      "region_tag": "US",
      "attrs": {
        "issuer": "Mercury Bank",
        "expires_at": "2028-09",
        "billing_zip": "19801"
      },
      "cold_ref": null
    },
    {
      "id": "node_card_02",
      "type": "card",
      "label": "Master *9012 (Wise)",
      "alias_l0": "Card_US_02",
      "status": "active",
      "isolation_group": "personal_us",
      "region_tag": "US",
      "attrs": {
        "issuer": "Wise US",
        "expires_at": "2027-11",
        "billing_zip": "90015"
      },
      "cold_ref": null
    },
    {
      "id": "node_card_03",
      "type": "card",
      "label": "Amex *3310 (JP)",
      "alias_l0": "Card_JP_01",
      "status": "active",
      "isolation_group": "team_jp",
      "region_tag": "JP",
      "attrs": {
        "issuer": "Amex Japan",
        "expires_at": "2027-04"
      },
      "cold_ref": null
    },
    {
      "id": "node_card_04",
      "type": "card",
      "label": "UnionPay *7741 (CMB)",
      "alias_l0": "Card_CN_01",
      "status": "active",
      "isolation_group": "personal_cn",
      "region_tag": "CN",
      "attrs": {
        "issuer": "招商银行",
        "expires_at": "2029-02"
      },
      "cold_ref": null
    },

    {
      "id": "node_phone_01",
      "type": "phone",
      "label": "+1 (415) ***-8821",
      "alias_l0": "Phone_US_01",
      "status": "active",
      "isolation_group": "work_us",
      "region_tag": "US",
      "attrs": {
        "carrier": "T-Mobile eSIM"
      },
      "cold_ref": null
    },
    {
      "id": "node_phone_02",
      "type": "phone",
      "label": "+81 90-****-4410",
      "alias_l0": "Phone_JP_01",
      "status": "active",
      "isolation_group": "team_jp",
      "region_tag": "JP",
      "attrs": {
        "carrier": "Rakuten Mobile"
      },
      "cold_ref": null
    },
    {
      "id": "node_phone_03",
      "type": "phone",
      "label": "+86 138-****-1092",
      "alias_l0": "Phone_CN_01",
      "status": "active",
      "isolation_group": "personal_cn",
      "region_tag": "CN",
      "attrs": {
        "carrier": "China Mobile"
      },
      "cold_ref": null
    },

    {
      "id": "node_proxy_01",
      "type": "proxy",
      "label": "US-LA-Resi-01",
      "alias_l0": "Proxy_US_01",
      "status": "active",
      "isolation_group": "work_us",
      "region_tag": "US",
      "attrs": {
        "protocol": "socks5",
        "host": "198.51.100.24",
        "port": "10808",
        "ip_type": "Static Residential",
        "expires_at": "2027-01-15"
      },
      "cold_ref": null
    },
    {
      "id": "node_proxy_02",
      "type": "proxy",
      "label": "JP-TYO-Static-02",
      "alias_l0": "Proxy_JP_01",
      "status": "active",
      "isolation_group": "team_jp",
      "region_tag": "JP",
      "attrs": {
        "protocol": "socks5",
        "host": "203.0.113.88",
        "port": "20808",
        "ip_type": "Native ISP",
        "expires_at": "2026-12-20"
      },
      "cold_ref": null
    },

    {
      "id": "node_id_01",
      "type": "identity",
      "label": "US-DE 公司账单地址 A",
      "alias_l0": "Identity_US_01",
      "status": "active",
      "isolation_group": "work_us",
      "region_tag": "US",
      "attrs": {
        "address": "800 N King St, Wilmington, DE 19801",
        "kyc_doc": "EIN + Utility Bill"
      },
      "cold_ref": null
    }
  ],
  "edges": [
    {
      "id": "edge_01",
      "source_hub_id": "node_email_01",
      "platform_id": "node_plat_aws",
      "linked_asset_ids": [
        "node_person_ray",
        "node_card_01",
        "node_phone_01",
        "node_proxy_01",
        "node_id_01"
      ],
      "status": "active",
      "account_meta": {
        "username": "rayyy-aws-prod",
        "registered_at": "2025-02-14",
        "common_ip": "198.51.100.24",
        "kyc_status": "Verified (US Business)",
        "notes": "主力生产环境，已开 MFA"
      },
      "runtime_secrets": [
        {
          "id": "sec_aws_01",
          "kind": "api_key",
          "name": "AWS_ACCESS_KEY_PROD",
          "scopes": ["s3:read", "ec2:manage"],
          "secret_hint": "AKIA****7X9Q",
          "local_paths": ["~/.aws/credentials"]
        }
      ],
      "session_binding": null
    },
    {
      "id": "edge_02",
      "source_hub_id": "node_email_01",
      "platform_id": "node_plat_google",
      "linked_asset_ids": [
        "node_person_ray",
        "node_card_01",
        "node_phone_01",
        "node_proxy_01"
      ],
      "status": "active",
      "account_meta": {
        "username": "rayyy",
        "registered_at": "2024-08-03",
        "common_ip": "198.51.100.24",
        "kyc_status": "Verified",
        "notes": "辅助邮箱绑定 wears-proton"
      }
    },
    {
      "id": "edge_03",
      "source_hub_id": "node_email_01",
      "platform_id": "node_plat_ms",
      "linked_asset_ids": [
        "node_person_ray",
        "node_card_01",
        "node_phone_01"
      ],
      "status": "active",
      "account_meta": {
        "username": "rayyy_ms",
        "registered_at": "2024-11-20"
      }
    },
    {
      "id": "edge_04",
      "source_hub_id": "node_email_01",
      "platform_id": "node_plat_muse",
      "linked_asset_ids": [
        "node_person_ray",
        "node_card_02"
      ],
      "status": "active",
      "account_meta": {
        "username": "rayyy_muse",
        "registered_at": "2025-05-10"
      }
    },
    {
      "id": "edge_05",
      "source_hub_id": "node_email_02",
      "platform_id": "node_plat_ms",
      "linked_asset_ids": [
        "node_person_ray",
        "node_card_04",
        "node_phone_03"
      ],
      "status": "active",
      "account_meta": {
        "username": "wears_qq",
        "registered_at": "2023-03-01"
      }
    },
    {
      "id": "edge_06",
      "source_hub_id": "node_email_02",
      "platform_id": "node_plat_muse",
      "linked_asset_ids": [
        "node_person_ray",
        "node_card_04"
      ],
      "status": "active",
      "account_meta": {
        "username": "wears_qq_muse"
      }
    },
    {
      "id": "edge_07",
      "source_hub_id": "node_email_03",
      "platform_id": "node_plat_aws",
      "linked_asset_ids": [
        "node_person_ray",
        "node_card_01",
        "node_phone_01",
        "node_proxy_01"
      ],
      "status": "active",
      "account_meta": {
        "username": "raylay-staging",
        "registered_at": "2025-09-12",
        "notes": "与 rayyy 同属 work_us 组，共用企业卡 *4829"
      }
    },
    {
      "id": "edge_08",
      "source_hub_id": "node_email_03",
      "platform_id": "node_plat_google",
      "linked_asset_ids": [
        "node_person_ray",
        "node_phone_01",
        "node_proxy_01"
      ],
      "status": "active",
      "account_meta": {
        "username": "raylay"
      }
    },
    {
      "id": "edge_09",
      "source_hub_id": "node_email_04",
      "platform_id": "node_plat_aws",
      "linked_asset_ids": [
        "node_person_jinnan",
        "node_card_01",
        "node_phone_02",
        "node_proxy_02"
      ],
      "status": "appealing",
      "account_meta": {
        "username": "jinnan-aws-jp",
        "registered_at": "2026-01-18",
        "common_ip": "203.0.113.88",
        "notes": "误绑了美区企业卡 *4829，触发地区漂移风控，正在申诉"
      },
      "incidents": [
        {
          "id": "inc_aws_01",
          "error_id": "AWS-SUSP-403",
          "case_id": "CASE-19482710",
          "trigger_tags": ["card_region_drift", "cross_group_card"],
          "opened_at": 1764019200,
          "followup_due": 1764192000,
          "summary": "账单卡归属 US 但登录代理位于 JP，已提交公司说明材料"
        }
      ]
    },
    {
      "id": "edge_10",
      "source_hub_id": "node_email_04",
      "platform_id": "node_plat_google",
      "linked_asset_ids": [
        "node_person_jinnan",
        "node_card_03",
        "node_phone_02",
        "node_proxy_02"
      ],
      "status": "active",
      "account_meta": {
        "username": "jinnan_jp",
        "registered_at": "2025-11-05"
      }
    },
    {
      "id": "edge_11",
      "source_hub_id": "node_email_05",
      "platform_id": "node_plat_google",
      "linked_asset_ids": [
        "node_person_ray",
        "node_card_02"
      ],
      "status": "active",
      "account_meta": {
        "username": "wearsyourloveray"
      }
    },
    {
      "id": "edge_12",
      "source_hub_id": "node_email_05",
      "platform_id": "node_plat_muse",
      "linked_asset_ids": [
        "node_person_ray",
        "node_card_02"
      ],
      "status": "active",
      "account_meta": {
        "username": "wyl_muse"
      }
    },
    {
      "id": "edge_13",
      "source_hub_id": "node_email_06",
      "platform_id": "node_plat_ms",
      "linked_asset_ids": [
        "node_person_ops",
        "node_phone_03"
      ],
      "status": "cooldown",
      "account_meta": {
        "username": "490515661_ms",
        "notes": "外包异地登录触发风控保护，暂停使用至下周"
      }
    },
    {
      "id": "edge_14",
      "source_hub_id": "node_email_07",
      "platform_id": "node_plat_aws",
      "linked_asset_ids": [
        "node_person_ops",
        "node_card_02"
      ],
      "status": "active",
      "account_meta": {
        "username": "wears-fox-eu"
      }
    },
    {
      "id": "edge_15",
      "source_hub_id": "node_email_07",
      "platform_id": "node_plat_ms",
      "linked_asset_ids": [
        "node_person_ops"
      ],
      "status": "active",
      "account_meta": {
        "username": "wears_fox_ms"
      }
    },
    {
      "id": "edge_16",
      "source_hub_id": "node_email_08",
      "platform_id": "node_plat_google",
      "linked_asset_ids": [
        "node_person_ray"
      ],
      "status": "active",
      "account_meta": {
        "username": "wears_proton_backup"
      }
    },
    {
      "id": "edge_17",
      "source_hub_id": "node_email_09",
      "platform_id": "node_plat_aws",
      "linked_asset_ids": [
        "node_person_ray"
      ],
      "status": "out",
      "account_meta": {
        "username": "legacy_aws_09",
        "notes": "已封禁报废，保留记录防重复踩坑"
      }
    },
    {
      "id": "edge_18",
      "source_hub_id": "node_email_10",
      "platform_id": "node_plat_ms",
      "linked_asset_ids": [
        "node_person_ray"
      ],
      "status": "out",
      "account_meta": {
        "username": "legacy_ms_10",
        "notes": "账号已停用归档"
      }
    }
  ]
}
```

---

## 3. 表格导入验收样例：`schemas/fixtures/mock_import_sample.csv`

> 供 `WO-003`（Rust 解析器单测）与 `WO-007`（前端全画布拖拽测试）直接使用。测试预期：解析器自动将 `邮箱` 映射为纵轴、`USER` 映射为使用者、`银行卡` 映射为卡片、`微软/AWS/MUSE/GOOGLE` 映射为平台列，并将末尾带 `OUT` 的两行自动打上 `status: "out"` 与黄色警告提示。

```csv
邮箱,USER,微软,AWS,MUSE,GOOGLE,银行卡
wears-qq@example.com,Ray,已注册,,已注册,,UnionPay *7741
rayyy@example.com,Ray,已注册,主力生产,已注册,已注册(绑定美区手机),Visa *4829
raylay@example.com,Ray,,测试环境,,已注册,Visa *4829
jinnan@example.com,Jinnan,,申诉中(CASE-19482710),,已注册,Amex *3310
wearsyourloveray@example.com,Ray,,,已注册,已注册,Master *9012
490515661-qq@example.com,Ops-02,冷却中,,,,
wears-fox@example.com,Ops-02,已注册,欧区节点,,,Master *9012
wears-proton@example.com,Ray,,,,备用恢复,
wearsyouloverray OUT,Ray,,已封禁,,已封禁,
wearsyourlovework OUT,Ray,已停用,,,,
```

---

## 4. 给 Architect Agent 的落盘自检命令

文件拆出落盘后，请执行以下校验确保契约零语法错误：

1. 使用任意 JSON Schema Draft 2020-12 校验器（如 `ajv-cli` 或 Rust `jsonschema` crate）验证 `schemas/fixtures/mock_vault_v01.json` 必须 100% 通过 `schemas/graph.schema.json`。
2. 校验引用完整性：`edges[*].source_hub_id`、`edges[*].platform_id` 以及 `edges[*].linked_asset_ids[*]` 中的每一个 ID 必须存在于 `nodes[*].id` 中，且所有 `platform_id` 指向节点的 `type` 严格为 `"platform"`。