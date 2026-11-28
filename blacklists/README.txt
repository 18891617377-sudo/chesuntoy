CHESUN Uninstaller external blacklists
======================================

本目录包含三类规则：

1. folder.txt / name.txt
   - 公开社区整理的目录/显示名关键词，用来补充“显示名和安装目录不一致”的情况。
   - 参考来源：
       https://gitee.com/softcnkiller/data
       https://www.landiannews.com/download/96213.html

2. sign.txt
   - 来源：Malware-Patch（MIT License）
       https://github.com/the1812/Malware-Patch
   - 由 certificate-map.json、display-names.json 和 253 个 .cer 证书主题派生。
   - 只把证书主题/品牌名当签名关键词使用，不复制其程序代码。
   - MIT 要求：再分发时保留版权与许可声明。完整许可见项目根 README。

3. SoftCNKiller 的 sign.txt 不使用
   - SoftCNKiller 官方 Gitee 仓库当前没有 LICENSE 文件，按默认版权“保留所有权利”处理。
   - 为避免把无明确许可的数字签名名单直接打包，本项目不内置它的 sign.txt / AppdataInfo.txt。
   - folder.txt / name.txt 只保留事实性短目录名与软件名，并在 README 中声明来源。

你可以直接替换/追加同格式文件：
  - sign.txt      每行一个签名主体
  - folder.txt    每行一个目录片段（可追加 Tab + 中文名）
  - name.txt      每行一个显示名关键词
  - publisher.txt 每行一个发布者关键词

程序也会读取：
  %LOCALAPPDATA%\CHESUN Uninstaller\Blacklists\*.txt
