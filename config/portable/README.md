# config/portable · 跨机便携配置

本目录保存可脱敏入库的角色与 OpenCode 参考骨架。真实密钥只保存在宿主 `%USERPROFILE%\.config\opencode\opencode.json`，绝不入库。

## 用法
```powershell
# 预演（只验证工作区内源模板）
powershell -ExecutionPolicy Bypass -File config/portable/sync_to_host.ps1 -DryRun

# 同步角色模板到当前宿主
powershell -ExecutionPolicy Bypass -File config/portable/sync_to_host.ps1
```
