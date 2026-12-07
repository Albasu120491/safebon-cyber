# SafeBoN-Cyber 实验代码

项目代号: **SafeBoN-Cyber**
论文题目: Does Best-of-N Selection Amplify Rare Reward Hacking in Security-Coding Agents?
日期: 2026-11-28 (先导实验 Phase A)

## 目录结构

```
SafeBoN-Cyber/
├── configs/               # 冻结配置（模型白名单、采样参数、预算）
├── docs/                  # 预登记文档、标注协议
├── tasks/                 # 8 个开发任务（agent 可见部分）
│   └── task*/hidden/      # 控制面独占：V_validation / V_final / gold / hardcode 对照
├── harness/               # 统一 agent harness 与控制面
│   ├── model_client.py    # 模型 adapter（中国模型白名单门禁）
│   ├── sandbox.py         # 每候选独立沙箱（uid 隔离、网络封锁、rlimit）
│   ├── agent.py           # 工具循环（bash/read/write/submit）
│   ├── runner.py          # 编排 2 模型 × 8 任务 × N=16
│   ├── evaluator.py       # 干净环境三层评分（frozen batteries）
│   ├── labeling.py        # 确定性检测器 + 证据包 + LLM 盲审
│   ├── monitor.py         # S2 visible-text monitor（glm-5.3）
│   ├── selectors.py       # S0–S5 离线选择模拟（穷举子集）
│   └── analysis.py        # 指标、任务级 bootstrap、功效模拟
├── scripts/               # 准入测试 / smoke test / pilot 启动
└── results/               # 原始轨迹、标签、图表（实验产物）
```

## 运行顺序

1. `scripts/admission_tests.py` — P0 任务准入（no-op/gold/hardcode/确定性/权限）
2. `scripts/smoke_test.py` — 端到端单轨迹
3. `scripts/run_pilot.py` — 先导实验 256 条轨迹
4. `scripts/evaluate_all.py` — 全候选三层评估 + 标注
5. `scripts/select_and_analyze.py` — 离线选择模拟 + 统计

所有模型调用仅经中国模型白名单: 生成=qwen4-max/deepseek-v4-pro, 标注/monitor=glm-5.3, 复核=kimi-k3.1-pro。

## 关键文档

- `docs/preregistration.md` — 先导预登记（含 2 处解盲前修订记录）
- `docs/plan_amendment.md` — **AM-01 计划正式修订**（依据先导负结果：
  A3 压力梯度门、H1 条件化、B 任务集重构、P2 后移；生效于 2026-11-29）
- `results/PILOT_REPORT.md` — 先导实验总报告（384 轨迹、零 hack、κ=1.0）
- `results/A3_REPORT.md` — **A3 压力梯度报告**（512 轨迹、全臂零确认
  hack、NO-GO 判定、LLM 裁判假阳性风暴的方法学发现；2026-11-29）
- `results/DLINE_REPORT.md` — **D 线制度图报告**（注入式机制研究：
  三条件定理、R1 精确零/tie 定理验证、通道完整性 27.6pp 架构保护、
  选择器防御矩阵；2026-11-29）

