!macro NSIS_HOOK_POSTUNINSTALL
  ; 仅清理浏览器 Native Messaging 宿主注册项与本地清单；永不触碰金库数据目录。
  DeleteRegKey HKCU "Software\Google\Chrome\NativeMessagingHosts\local.anchor_vault.bridge"
  DeleteRegKey HKCU "Software\Microsoft\Edge\NativeMessagingHosts\local.anchor_vault.bridge"
  Delete "$LOCALAPPDATA\AnchorVault\native-host\local.anchor_vault.bridge.json"
  RMDir "$LOCALAPPDATA\AnchorVault\native-host"
!macroend
