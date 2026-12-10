# 可重复异常样本 `anomaly-mix`

本目录由 `artrepo.fixtures.build_anomaly_sample` 以**固定字节**生成，是一套包含全部要求
异常类别 的恢复演练样本：

- 乱序写入的已提交事务帧（T1–T6 物理顺序与 revision 顺序不一致）；
- 多事务交错未提交（`committed:false` 帧、`begin` 帧、两个帧头部互相穿插的字节块）；
- CRC 损坏帧、流中半写帧、尾部截断帧、无魔数垃圾字节；
- 校验失败的残缺包 `broken@1.0.0`，以及依赖它而被级联拒绝的 `downstream@1.0.0`；
- 压实临时段 `index/*.tmp`、暂存包 `packages/tmp/*.part`、无引用孤儿 blob；
- 伪版次指针 `meta/state.json`（rev=99）。

## 预期恢复结果

- 版次：`4`；保留事务：`tx-base-1`、`tx-util-2`、`tx-app-3`、`tx-tool-4`；
- 有效集合：`base@1.0.0`、`util@1.0.0`（依赖 base）、`app@1.0.0`（依赖 util+base）、
  `tool@2.0.0`；
- 拒绝：`rev=5 package_checksum_failed`、`rev=6 DEPENDENCY_CLOSURE_VIOLATION`；
- 清除：4 个坏/孤儿/被拒 blob、3 类残件；原始 WAL 隔离到 `wal/quarantine/`。

## 演练方式

恢复会**修复并改写**样本目录，因此请先复制到临时位置，或重新生成：

```bash
# 方式一：复制随仓样本演练
cp -r samples/anomaly-mix /tmp/anomaly-copy
python3 -m artrepo.cli recover --data-dir /tmp/anomaly-copy --json

# 方式二：重新生成全新 pristine 样本
python3 -m artrepo.cli fixtures --out /tmp/anomaly-mix
python3 -m artrepo.cli recover --data-dir /tmp/anomaly-mix --json
# 再恢复一次，确认重复恢复结果一致
python3 -m artrepo.cli recover --data-dir /tmp/anomaly-mix --json
```

`sample-manifest.json` 记录了生成器声明的预期坐标、保留/删除 SHA 与残件路径，
`scripts/acceptance.py` Phase A 与 `tests/test_recovery.py` 会自动核对这些断言。
