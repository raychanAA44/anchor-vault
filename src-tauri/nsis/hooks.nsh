!macro NSIS_HOOK_PREUNINSTALL
  ; Tauri v2 默认卸载页提供“Delete the application data”勾选框；勾选会 RmDir /r
  ; $APPDATA\local.anchor-vault.app（即 app_data_dir 金库目录）。卸载逻辑执行前强制清零，
  ; 无论界面是否勾选、被动/静默卸载，均不删除应用数据或金库目录。
  StrCpy $DeleteAppDataCheckboxState 0
!macroend

!macro NSIS_HOOK_POSTUNINSTALL
  ; 仅清理浏览器 Native Messaging 宿主注册项与本地清单；永不触碰金库数据目录。
  DeleteRegKey HKCU "Software\Google\Chrome\NativeMessagingHosts\local.anchor_vault.bridge"
  DeleteRegKey HKCU "Software\Microsoft\Edge\NativeMessagingHosts\local.anchor_vault.bridge"
  Delete "$LOCALAPPDATA\AnchorVault\native-host\local.anchor_vault.bridge.json"
  RMDir "$LOCALAPPDATA\AnchorVault\native-host"
!macroend
