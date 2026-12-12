@echo off
title BMU Lab Sandbox - Cloudflare Public HTTPS Tunnel
cd /d "%~dp0"
echo Acilan https://...trycloudflare.com linkini telebelere gonderin!
cloudflared.exe tunnel --url http://127.0.0.1:8080
pause
