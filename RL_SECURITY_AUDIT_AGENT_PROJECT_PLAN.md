# 仓库级源代码安全审计 RL Agent 项目规划

> 目标：基于 `/mnt/data/sec_rl_agent_data/reposvul/raw` 下 ReposVul 的 C/C++ 样本，从零实现一个面向仓库级源代码安全审计的大模型智能体，并系统实践 SFT、奖励建模、PPO/GRPO、DPO、工具调用、过程监督、评估和工程部署中会遇到的关键问题。

## 0. 项目定位

### 项目名称

仓库级 C/C++ 漏洞审计智能体的强化学习优化系统

### 一句话目标

构建一个能够读取 CVE 描述、补丁上下文、仓库提交窗口、静态分析结果和代码片段的安全审计 Agent，通过监督微调与强化学习优化，使其在仓库级上下文中更准确地定位漏洞文件、判断漏洞类型、解释成因并生成修复建议。

### 当前数据基础

本机已有数据：

- `/mnt/data/sec_rl_agent_data/reposvul/raw/ReposVul_c.jsonl`：4010 条 C 样本。
- `/mnt/data/sec_rl_agent_data/reposvul/raw/ReposVul_cpp.jsonl`：689 条 C++ 样本。

数据字段已观察到：

- 漏洞元数据：`cve_id`、`cwe_id`、`cve_description`、`cvss`、`publish_date`、CVSS 向量字段。
- 仓库元数据：`project`、`commit_id`、`commit_message`、`commit_date`、`url`、`html_url`。
- 提交窗口：`windows_before`、`windows_after`、`parents`。
- 代码细节：`details` 中包含 `file_name`、`file_language`、`code`、`code_before`、`code_after`、`patch`、`function_before`、`function_after`、`target`。
- 工具信号：`static.flawfinder`、`static.rats`、`static.semgrep`、`static.cppcheck`、`llm_check`、`static_check`。
- CWE 知识：`cwe_descripiton`、`cwe_consequence`、`cwe_method`、`cwe_solution`。

注意：我没有在当前仓库中找到你的简历原文，因此最后的“简历项目经历”先采用算法工程/安全工程简历常见的量化 bullet 格式。等你提供简历后，再按你的真实行文风格精修。

## 1. 最终要做出的系统

### 1.1 系统能力

Agent 输入：

- 一个仓库级审计任务，包括 CVE 描述、候选提交窗口、候选文件、patch、修复前后代码、静态工具结果。

Agent 输出：

- 漏洞是否存在。
- 漏洞文件和函数定位。
- CWE 类型判断。
- 漏洞触发路径和根因解释。
- 参考修复建议或补丁摘要。
- 置信度与证据链。

Agent 可用工具：

- 代码检索：按文件、函数、调用关系、patch hunk 检索。
- 静态分析信号读取：flawfinder、rats、semgrep、cppcheck。
- 代码结构解析：Tree-sitter 或 clangd。
- 历史提交窗口检索：`windows_before`、`windows_after`。
- CWE 知识库查询。

### 1.2 技术路线

推荐分三层做：

1. SFT 基线：让模型学会“看代码、看 patch、输出审计报告”。
2. Agent 环境：把仓库审计拆成多步决策，训练模型选择检索动作、分析动作和最终回答动作。
3. RL 优化：用可验证奖励和偏好奖励优化模型，让它少误报、少漏报、证据更完整。

## 2. 仓库建议结构

建议后续在当前目录下组织为：

```text
security-rl-agent/
  data/
    raw/                      # 可软链接到 ReposVul 原始 JSONL
    processed/                # 清洗、切分、采样后的训练数据
    sft/                      # 指令微调数据
    preference/               # 偏好对数据
    rl/                       # rollouts 和奖励日志
  configs/
    data.yaml
    sft.yaml
    reward.yaml
    rl_grpo.yaml
    eval.yaml
  src/
    data/
      parse_reposvul.py
      build_sft_dataset.py
      build_preference_dataset.py
    agent/
      env.py
      actions.py
      prompts.py
      tools.py
      memory.py
    reward/
      rule_reward.py
      process_reward.py
      reward_model.py
    train/
      sft.py
      dpo.py
      grpo.py
      ppo.py
    eval/
      metrics.py
      run_eval.py
      error_analysis.py
    utils/
  scripts/
    prepare_data.sh
    train_sft.sh
    train_grpo.sh
    eval.sh
  reports/
    data_profile.md
    baseline_report.md
    rl_report.md
    error_analysis.md
  notebooks/
  README.md
```

## 3. 第一步：理解数据与任务边界

### 3.1 数据画像

你需要先写一个数据画像脚本，输出：

- C/C++ 样本数量。
- 项目数量、CVE 数量、CWE 分布。
- 每个样本平均文件数、平均 patch 长度、平均代码 token 长度。
- `target` 标签分布，尤其是漏洞文件、非漏洞文件、不确定文件的比例。
- `llm_check`、`static_check`、静态工具命中率。
- 按 project 分组，避免同一项目泄漏到 train/test。

核心问题：

- ReposVul 是 commit/CVE 级数据，不是传统单函数分类数据。
- `details` 通常是一条 CVE 下的多个候选文件，真正的训练样本要从 CVE 级任务构造。
- 不能随机按文件切分，否则同一 CVE 或同一项目的相似代码会造成数据泄漏。

### 3.2 推荐数据切分

使用三种切分，分别回答不同问题：

- `random_file_split`：快速调试，只用于 smoke test。
- `cve_split`：同一 CVE 不跨集合，作为主要离线实验。
- `project_split`：同一项目不跨集合，作为最可信的泛化评估。

最终论文/简历指标优先报告 `project_split`。

### 3.3 构造任务格式

每个 CVE 构造成一个仓库级任务：

```json
{
  "task_id": "CVE-xxxx_project_commit",
  "instruction": "审计以下仓库提交窗口，判断哪些文件包含安全漏洞并给出证据。",
  "context": {
    "cve_description": "...",
    "cwe_id": ["CWE-119"],
    "commit_message": "...",
    "windows_before": [...],
    "windows_after": [...],
    "candidate_files": [...]
  },
  "answer": {
    "vulnerable_files": [...],
    "cwe": "...",
    "root_cause": "...",
    "fix_summary": "..."
  }
}
```

## 4. 第二步：做非 RL 基线

先不要直接上 RL。RL 的收益必须建立在强基线之上，否则你不知道提升来自哪里。

### 4.1 规则基线

实现以下基线：

- 静态工具投票：任一工具命中则报漏洞。
- patch 关键词：`bounds`、`overflow`、`race`、`free`、`null`、`permission` 等关键词。
- CWE 先验：根据 CVE 描述关键词映射 CWE。
- 修复前后 diff hunk 定位：patch 涉及文件作为候选漏洞文件。

指标：

- 文件级 Precision / Recall / F1。
- CVE 级 Top-1 / Top-3 命中率。
- CWE 分类准确率。

### 4.2 LLM 零样本基线

让基础模型直接输出：

- 漏洞文件。
- 漏洞类型。
- 根因。
- 修复建议。

记录常见错误：

- 只根据 CVE 描述猜 CWE，忽略代码。
- 看到 patch 就复述修复，不会定位修复前漏洞。
- 对大型文件上下文不足。
- 高置信度误报。

### 4.3 RAG + LLM 基线

加入检索：

- 按 patch hunk 检索相邻函数。
- 按 CWE 关键词检索危险 API。
- 按 commit window 检索近期安全相关文件。
- 对 C/C++ 用 Tree-sitter 抽取函数边界。

这一步的目标是得到一个强 SFT 数据生成器和 RL 环境雏形。

## 5. 第三步：监督微调 SFT

### 5.1 SFT 数据构造

构造三类样本：

1. 判别样本：判断候选文件是否存在漏洞。
2. 定位样本：从候选文件列表中选出漏洞文件和函数。
3. 报告样本：生成结构化审计报告。

输出格式固定为 JSON，降低评估难度：

```json
{
  "is_vulnerable": true,
  "vulnerable_files": ["src/dns.cpp"],
  "cwe": ["CWE-119"],
  "evidence": [
    {
      "file": "src/dns.cpp",
      "reason": "长度字段未充分校验，可能导致越界读取/写入"
    }
  ],
  "fix": "增加长度边界检查并拒绝异常压缩指针"
}
```

### 5.2 推荐模型

优先用开源可训练模型：

- 小规模验证：Qwen2.5-Coder-1.5B/3B、DeepSeek-Coder-1.3B/6.7B。
- 正式实验：Qwen2.5-Coder-7B、Qwen3-Coder 系列、DeepSeek-Coder-V2-Lite。

训练方式：

- LoRA / QLoRA。
- 先单文件，后多文件。
- 先短上下文，后长上下文。

### 5.3 SFT 里你要学会的问题

- 指令模板如何影响输出稳定性。
- 长上下文截断会损失哪些漏洞证据。
- 正负样本不平衡如何处理。
- 结构化输出如何做 JSON 修复。
- 数据泄漏如何检测。
- 模型是否在“背 CVE 描述”，而不是审计代码。

## 6. 第四步：把审计过程建成 RL 环境

### 6.1 MDP 定义

状态 `s_t`：

- 当前任务元数据。
- 已查看文件/函数。
- 已调用工具结果。
- 当前中间推理摘要。
- 剩余预算，如最大 8 次动作。

动作 `a_t`：

- `search_file(query)`：按文件名或关键词检索。
- `open_file(file)`：查看候选文件。
- `inspect_function(file, function)`：查看函数。
- `run_static_tool(file)`：读取静态分析结果。
- `query_cwe(cwe_id)`：查看 CWE 知识。
- `compare_patch(file)`：查看修复前后 diff。
- `final_answer(json)`：提交审计结论。

奖励 `r_t`：

- 最终答案正确：文件定位、CWE、漏洞存在性、报告质量。
- 过程奖励：是否查看了真实漏洞文件、是否使用了相关 patch、是否引用了正确 CWE。
- 成本惩罚：动作次数、无关文件打开数、重复工具调用。

终止条件：

- 模型提交 `final_answer`。
- 达到最大步数。
- 输出格式非法且修复失败。

### 6.2 先做 Gym 风格环境

实现一个 `VulAuditEnv`：

```python
obs = env.reset(task_id)
obs, reward, done, info = env.step(action)
```

这一步的重点不是模型，而是验证：

- 每个动作是否可复现。
- 奖励是否稳定。
- 轨迹是否能保存。
- 同一任务多次 rollout 是否能比较优劣。

## 7. 第五步：奖励设计

### 7.1 结果奖励

文件定位奖励：

- 完全命中漏洞文件：`+2.0`
- Top-k 命中：`+1.0`
- 错报一个无关文件：`-0.3`
- 漏掉真实漏洞文件：`-1.0`

CWE 奖励：

- 精确 CWE 命中：`+1.0`
- CWE 大类相近：`+0.3`
- 完全错误：`-0.5`

报告奖励：

- 包含具体文件/函数证据：`+0.5`
- 根因与 patch 一致：`+0.8`
- 修复建议可执行：`+0.5`
- 只泛泛而谈：`-0.5`

格式奖励：

- JSON 可解析：`+0.2`
- 字段齐全：`+0.2`
- 不合法 JSON：`-0.5`

### 7.2 过程奖励

过程奖励用于解决稀疏奖励问题：

- 打开真实漏洞文件：`+0.5`
- 检查包含 patch hunk 的函数：`+0.5`
- 读取静态工具真实阳性：`+0.2`
- 连续重复查看同一文件：`-0.2`
- 在没有看代码时直接回答：`-0.5`

### 7.3 奖励风险

必须防止 reward hacking：

- 模型可能总是选择 patch 文件，因为 patch 文件经常就是答案。
- 模型可能复述 CVE 描述，不进行代码审计。
- 模型可能为了格式奖励输出空洞 JSON。
- 模型可能过度依赖静态工具，导致误报高。

对应消融：

- 去掉 CVE 描述，只给代码和 patch。
- 去掉 patch，只给修复前代码和候选文件。
- 去掉静态工具，只用代码。
- project split 下单独评估。

## 8. 第六步：RL 算法学习与实践路线

### 8.1 从简单到复杂

阶段 A：Contextual Bandit

- 每个任务只做一次文件选择。
- 学会 reward、policy、exploration、off-policy 数据。
- 目标：理解“奖励如何驱动选择”。

阶段 B：REINFORCE

- 多步动作，最终奖励回传。
- 学会 return、baseline、variance。
- 目标：理解稀疏奖励和信用分配。

阶段 C：Actor-Critic

- 增加 value model。
- 学会 advantage、GAE、critic collapse。
- 目标：理解为什么 PPO 需要 value。

阶段 D：PPO

- 用 KL 约束防止模型偏离 SFT。
- 学会 clip ratio、KL penalty、entropy bonus。
- 目标：得到第一个可用 RL Agent。

阶段 E：GRPO

- 对同一任务采样多个回答，用组内相对奖励替代 value model。
- 适合大模型推理任务，工程复杂度低于 PPO。
- 目标：正式主线推荐用 GRPO。

阶段 F：DPO / IPO / KTO

- 从 rollout 中构造好坏答案对。
- 不需要在线环境，训练稳定。
- 目标：作为 RL 替代路线和对照实验。

### 8.2 推荐主线

实际项目建议：

1. SFT 得到格式稳定的审计模型。
2. 用 SFT 模型在环境中 rollout，每题采样 4 到 8 条轨迹。
3. 用规则奖励打分，构造 preference pairs。
4. 先做 DPO，快速验证偏好学习是否提升。
5. 再做 GRPO，优化多步 Agent 轨迹。
6. 最后只在有余力时做 PPO。

理由：

- PPO 工程复杂，调参成本高。
- GRPO 对代码审计这类可验证任务更直接。
- DPO 可以从已有 rollout 离线训练，适合快速出成果。

## 9. 第七步：Agent 轨迹格式

每条 rollout 保存为：

```json
{
  "task_id": "...",
  "trajectory": [
    {
      "step": 1,
      "observation": "...",
      "action": {"type": "open_file", "file": "src/dns.cpp"},
      "tool_result": "..."
    },
    {
      "step": 2,
      "action": {"type": "compare_patch", "file": "src/dns.cpp"},
      "tool_result": "..."
    },
    {
      "step": 3,
      "action": {"type": "final_answer", "answer": {...}},
      "reward": 3.8
    }
  ],
  "final_reward": 3.8,
  "metrics": {
    "file_hit": true,
    "cwe_hit": true,
    "json_valid": true,
    "steps": 3
  }
}
```

保存轨迹是 RL 项目成败关键。没有轨迹，你无法解释模型为什么变好或变坏。

## 10. 第八步：评估体系

### 10.1 自动指标

文件级：

- Precision
- Recall
- F1
- Top-1 / Top-3 hit rate

CVE 级：

- 是否至少命中一个真实漏洞文件。
- 是否完整命中所有漏洞文件。
- CWE accuracy / macro F1。

报告级：

- JSON validity。
- Evidence coverage。
- Fix consistency。
- Hallucination rate。

Agent 级：

- 平均动作数。
- 无关文件打开数。
- 工具调用成功率。
- 单任务平均 token 成本。

### 10.2 人工抽检

每轮实验抽 30 个 case：

- 10 个真阳性。
- 10 个误报。
- 10 个漏报。

记录：

- 模型到底看了哪些文件。
- 错误来自数据标签、检索失败、推理失败还是奖励设计失败。
- 是否存在“看对了证据但答错”的情况。

## 11. 第九步：实验矩阵

最低可交付实验：

| 实验 | 训练方式 | 上下文 | 工具 | 目标 |
| --- | --- | --- | --- | --- |
| Rule | 无 | patch + static | 是 | 最弱基线 |
| LLM-ZS | 无 | CVE + code | 否 | 零样本基线 |
| RAG-LLM | 无 | 检索代码 | 是 | 检索增强基线 |
| SFT | SFT | 固定上下文 | 否 | 格式和能力基线 |
| SFT+RAG | SFT | 检索上下文 | 是 | 强基线 |
| DPO | DPO | rollout pairs | 是 | 偏好优化 |
| GRPO | GRPO | 多步 Agent | 是 | 主实验 |

必须做的消融：

- without CVE description
- without patch
- without static tools
- without process reward
- random split vs project split

## 12. 第十步：工程实现顺序

### Milestone 1：数据与基线

交付物：

- `reports/data_profile.md`
- `data/processed/*.jsonl`
- 规则基线评估脚本
- LLM 零样本评估脚本

你要掌握：

- JSONL 数据处理。
- 项目级切分。
- 安全标签噪声。
- 基础评估指标。

### Milestone 2：SFT

交付物：

- SFT 训练集。
- LoRA 训练脚本。
- SFT 模型评估报告。

你要掌握：

- 指令微调。
- LoRA/QLoRA。
- 长上下文截断。
- 结构化输出约束。

### Milestone 3：Agent 环境

交付物：

- `VulAuditEnv`
- 工具接口。
- rollout 采样器。
- 轨迹日志。

你要掌握：

- MDP 建模。
- 动作空间设计。
- 工具调用。
- 过程可观测性。

### Milestone 4：奖励系统

交付物：

- 规则奖励函数。
- 过程奖励函数。
- 奖励分布报告。
- reward hacking casebook。

你要掌握：

- 稀疏奖励。
- 过程监督。
- KL 约束。
- 奖励归一化。
- 奖励漏洞。

### Milestone 5：DPO/GRPO

交付物：

- preference pairs。
- DPO 训练结果。
- GRPO 训练结果。
- 消融实验。

你要掌握：

- 偏好学习。
- group relative advantage。
- rollout 采样温度。
- KL collapse。
- 训练不稳定排查。

### Milestone 6：总结与简历化

交付物：

- `reports/final_report.md`
- 项目 README。
- 一页架构图。
- 简历 bullet。
- 面试问答材料。

## 13. 实践中最可能遇到的问题

### 数据问题

- 同一 CVE 下多个文件并不都是真漏洞文件。
- `target` 标签可能位于 `details` 内部，不一定是顶层字段。
- patch 往往泄露答案，必须设计无 patch 实验。
- C/C++ 文件很长，模型上下文放不下。
- project split 后指标会明显下降，这是正常且更可信的。

### 模型问题

- 模型输出 JSON 不合法。
- 模型看见 CVE 描述后过度自信。
- 模型无法区分修复代码和漏洞代码。
- 模型会把“安全相关 patch”都当成漏洞。
- 小模型对复杂 C++ 模板和宏理解弱。

### RL 问题

- 奖励太稀疏，模型学不到。
- 奖励太密，模型学会钻规则漏洞。
- PPO KL 爆炸或训练退化。
- GRPO 组内样本分数全一样，优势为零。
- rollout 成本高，训练速度慢。
- 过程奖励和最终奖励冲突。

### 工程问题

- 静态工具安装和版本不可复现。
- Tree-sitter 解析 C/C++ 宏不完整。
- 长代码检索召回不稳定。
- 多进程 rollout 日志难对齐。
- 评估脚本必须固定随机种子。

## 14. 推荐学习顺序

按项目推进学习，不要先脱离项目刷理论。

1. 机器学习基础：分类、过拟合、数据泄漏、指标。
2. 大模型微调：SFT、LoRA、QLoRA、指令数据。
3. RL 基础：MDP、policy、value、return、advantage。
4. Policy gradient：REINFORCE、baseline、variance。
5. Actor-Critic：value function、GAE。
6. PPO：clip、KL、entropy、reward normalization。
7. 偏好优化：RM、DPO、IPO、KTO。
8. LLM RL：GRPO、RLAIF、process reward、verifiable reward。
9. Agent：tool use、planning、memory、trajectory。
10. 安全审计：CWE、C/C++ 内存安全、竞态、权限、输入校验。

## 15. 可写进简历的项目经历草稿

如果你的简历是“项目名称 + 技术栈 + 量化 bullet”的格式，可以先写成：

**仓库级源代码安全审计智能体强化学习优化系统**

技术栈：Python、PyTorch、Transformers、LoRA/QLoRA、DPO/GRPO/PPO、Tree-sitter、Semgrep、Cppcheck、C/C++、ReposVul

- 基于 ReposVul 中 4,699 条 C/C++ CVE 样本构建仓库级漏洞审计数据流水线，完成 CVE/项目级去泄漏切分、patch/函数级上下文抽取、静态分析结果融合和结构化 SFT/Preference/RL 训练样本生成。
- 设计面向仓库级代码审计的多步 Agent 环境，将漏洞定位建模为 `检索文件-查看函数-对比补丁-读取静态工具-提交审计报告` 的 MDP，并实现轨迹采样、动作预算、工具调用和 JSON 结构化输出校验。
- 构建文件定位、CWE 分类、证据覆盖、修复一致性和工具调用成本组成的混合奖励函数，结合过程奖励缓解稀疏反馈问题，并通过消融实验分析 CVE 描述、patch 信息和静态工具信号对模型行为的影响。
- 在 SFT 基线基础上引入 DPO/GRPO 强化优化，通过同题多轨迹采样构造偏好对，使模型从结果正确性和审计过程质量两个维度学习，降低无依据误报并提升漏洞文件 Top-k 命中率。
- 建立项目级泛化评估体系，覆盖文件级 Precision/Recall/F1、CVE 级命中率、CWE Macro-F1、报告 JSON 有效率、平均动作数和 token 成本，并沉淀误报/漏报 casebook 支持奖励函数迭代。

等实验有真实数字后，把 bullet 改成：

- “将 project split 下文件级 F1 从 X 提升到 Y”
- “将漏洞文件 Top-3 命中率提升 X%”
- “将无效 JSON 输出率从 X% 降到 Y%”
- “在去除 patch 的泛化评估中仍保持 X 的 Recall”

## 16. 最小可行版本 MVP

如果你想最快做出能展示的项目，按这个顺序：

1. 写数据画像脚本。
2. 构造 CVE 级任务数据。
3. 做规则基线和 LLM 零样本基线。
4. 做 SFT 数据和 LoRA 微调。
5. 实现 `VulAuditEnv`，支持 5 个动作。
6. 用 SFT 模型 rollout，每题采样 4 个答案。
7. 用规则奖励构造 chosen/rejected。
8. 跑 DPO。
9. 跑 GRPO。
10. 写最终报告和简历 bullet。

## 17. 第一周具体任务

Day 1：

- 建立仓库结构。
- 写 `parse_reposvul.py`。
- 输出数据字段统计、样本数量、CWE 分布。

Day 2：

- 实现 `cve_split` 和 `project_split`。
- 构造单文件判别样本。
- 跑规则基线。

Day 3：

- 构造多文件 CVE 级任务。
- 设计结构化输出 schema。
- 跑 LLM 零样本或小模型推理基线。

Day 4：

- 用 Tree-sitter 抽函数。
- 构造 RAG 检索上下文。
- 比较无检索和有检索差异。

Day 5：

- 生成 SFT 数据。
- 跑小模型 LoRA smoke test。
- 检查输出格式和错误样例。

Day 6：

- 实现 `VulAuditEnv`。
- 写 5 个工具动作。
- 手工跑 20 条轨迹。

Day 7：

- 实现规则奖励。
- 输出 reward distribution。
- 写第一版 `reports/baseline_report.md`。

## 18. 项目完成标准

这个项目不以“跑过 RL”作为完成标准，而以以下结果作为完成标准：

- 有可信的数据切分，避免泄漏。
- 有至少 3 个强弱不同的基线。
- 有可复现 Agent 环境和轨迹日志。
- 有清晰奖励函数和 reward hacking 分析。
- 有 DPO 或 GRPO 的真实提升。
- 有 project split 下的最终指标。
- 有误报/漏报分析。
- 有可以解释给面试官的系统架构和算法取舍。

