#!/usr/bin/env bash
# Positive leak fixture: local homelab and credential paths
cat /home/example-user/kb/notes.md
source /etc/example-queue/queue.env
ssh -i ~/.ssh/id_ed25519 user@example.com
echo 'C:\Users\alice\Documents\private.txt'
