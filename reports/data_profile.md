# ReposVul 数据画像

## 总览

- CVE 级记录数：4699
- detail/文件级记录数：12106
- 项目数：750
- CWE 数：164
- 缺失 `details` 的 CVE 数：0
- 包含多个 `details` 的 CVE 数：1869

## 输入文件

| File | CVE Records | Detail Records | Projects | CWE Types |
| --- | ---: | ---: | ---: | ---: |
| `/mnt/data/sec_rl_agent_data/reposvul/raw/ReposVul_c.jsonl` | 4010 | 9761 | 596 | 149 |
| `/mnt/data/sec_rl_agent_data/reposvul/raw/ReposVul_cpp.jsonl` | 689 | 2345 | 193 | 105 |

## 标签分布

### `details.target`

| Value | Count |
| --- | ---: |
| `-1` | 4528 |
| `0` | 3764 |
| `missing` | 3085 |
| `1` | 729 |

解释建议：通常可先把 `target == 1` 当作漏洞文件，`target == 0` 当作非漏洞文件，`target == -1` 或缺失单独保留为不确定/辅助上下文，避免直接混入二分类训练。

### `llm_check`

| Value | Count |
| --- | ---: |
| `1` | 4821 |
| `0` | 4200 |
| `missing` | 3085 |

### `static_check`

| Value | Count |
| --- | ---: |
| `0` | 7856 |
| `missing` | 3085 |
| `1` | 1165 |

## 静态工具命中

| Tool | Hit | Miss |
| --- | ---: | ---: |
| `cppcheck` | 88 | 8933 |
| `flawfinder` | 931 | 8090 |
| `rats` | 419 | 8602 |
| `semgrep` | 167 | 8854 |

## 长度统计

| Field | Count | Mean | Median | P95 | Max |
| --- | ---: | ---: | ---: | ---: | ---: |
| `details_per_cve` | 4699 | 2.58 | 1 | 7 | 276 |
| `code_chars` | 12106 | 52981.0 | 21393.5 | 197892 | 4448419 |
| `patch_chars` | 12106 | 1394.86 | 621.0 | 4757 | 85598 |
| `function_before_count` | 12106 | 8.33 | 0.0 | 46 | 491 |
| `function_after_count` | 12106 | 8.37 | 0.0 | 46 | 491 |

## Top CWE

| CWE | Count |
| --- | ---: |
| `CWE-119` | 660 |
| `CWE-125` | 601 |
| `CWE-787` | 520 |
| `CWE-476` | 348 |
| `CWE-20` | 337 |
| `CWE-416` | 291 |
| `CWE-190` | 238 |
| `NVD-CWE-noinfo` | 210 |
| `CWE-200` | 205 |
| `CWE-399` | 178 |
| `CWE-400` | 155 |
| `CWE-264` | 146 |
| `CWE-362` | 112 |
| `CWE-120` | 109 |
| `CWE-401` | 98 |
| `CWE-189` | 92 |
| `CWE-122` | 89 |
| `CWE-415` | 74 |
| `CWE-369` | 64 |
| `CWE-835` | 61 |

## Top Projects

| Project | Count |
| --- | ---: |
| `torvalds/linux` | 1098 |
| `imagemagick/imagemagick` | 275 |
| `gpac/gpac` | 143 |
| `the-tcpdump-group/tcpdump` | 128 |
| `tensorflow/tensorflow` | 114 |
| `ffmpeg/ffmpeg` | 112 |
| `radareorg/radare2` | 69 |
| `php/php-src` | 62 |
| `vim/vim` | 61 |
| `chromium/chromium` | 57 |
| `freerdp/freerdp` | 56 |
| `imagemagick/imagemagick6` | 45 |
| `curl/curl` | 40 |
| `mozilla/gecko-dev` | 39 |
| `gregkh/linux` | 38 |
| `qemu/qemu` | 36 |
| `facebook/hhvm` | 35 |
| `krb5/krb5` | 34 |
| `libraw/libraw` | 32 |
| `mruby/mruby` | 31 |

## 下一步决策

1. 先实现 `project_split`，避免同一项目泄漏到训练集和测试集。
2. 从 `details.target == 1/0` 构造第一版单文件判别数据，暂时排除 `-1/missing`。
3. 再按 CVE 聚合多个 `details`，构造仓库级多文件审计任务。
4. 训练前必须保留 `without_patch` 版本，否则模型容易通过 patch 直接猜答案。
