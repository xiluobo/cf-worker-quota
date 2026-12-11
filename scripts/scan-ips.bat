@echo off
chcp 65001 >nul
setlocal
cd /d "%~dp0.."
echo === 免费 Cloudflare IP 查找 / 实测 ===
echo 先关掉电脑上的代理软件，不然延迟是假的。
echo.
where node >nul 2>nul
if errorlevel 1 (
  echo 没装 Node.js。去 https://nodejs.org 装 LTS 版，装完再双击这个文件。
  pause
  exit /b 1
)
node --version
echo.
echo 正在聚合公开列表并实测（TLS + /cdn-cgi/trace），候选多时会跑几分钟。
echo 想改参数就编辑这个文件最后一行，例如加 --official-samples 500
echo.
node scripts\scan-ips.mjs --concurrency 30 --rate 30 --timeout 4000 --per-country 5 %*
echo.
echo 结果在 nodes\scanned\ ：cloudflare.txt / proxyip.txt / report.json
echo 确认没问题后，把 cloudflare.txt 内容复制到 nodes\cloudflare.txt 提交，
echo 再去 GitHub Actions 点 Replace Worker IPs 一键替换。
pause
