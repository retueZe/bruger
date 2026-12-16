#!/bin/bash
set -euo pipefail

ysql=(/home/yugabyte/bin/ysqlsh -h yugabytedb -U yugabyte -d yugabyte -v ON_ERROR_STOP=1 -q)

if [ -z "$("${ysql[@]}" -tAc "SELECT to_regclass('public.client')")" ]; then
    "${ysql[@]}" -f /deploy/schema.sql
    echo "schema applied"
else
    echo "schema already applied"
fi

"${ysql[@]}" -f /deploy/seed.sql
echo "seed applied"
