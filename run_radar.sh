#!/bin/bash
# run_radar.sh: runs Radar from Linux. cron starts it on a schedule.
# Usage: run_radar.sh          -> find new domains (discover.py)
#        run_radar.sh review   -> check the leads (review.py)
#
# Example crontab (crontab -e):
#   0 3,9,15,21 * * * /path/to/radar/run_radar.sh
#   0 22 * * *        /path/to/radar/run_radar.sh review

# Work in the folder this script is in, wherever Radar was copied.
cd "$(dirname "$0")" || exit 1
mkdir -p logs

if [ "$1" = "review" ]; then
    script="review.py"
else
    script="discover.py"
fi

echo "===== $(date '+%Y-%m-%d %H:%M') linux $script =====" >> logs/radar.log
/usr/bin/python3 -u "$script" >> logs/radar.log 2>&1
