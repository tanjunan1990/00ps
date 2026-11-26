#!/usr/bin/env bash
# tests/live/ordering.sh — LiME loaded BEFORE the sensor.
#
# The table row "LiME loaded before sensor" claims TOOL-PARTIAL: no pre-arm,
# so the pages written before the sensor confirms the actor stay real.  This
# reproduces that ordering: start the dump, load the sensor while it runs, and
# keep the image so the prefix can be measured against the tail.
set -u

BASE=/home/chomkleoo/live-sweep
OUT=$BASE/ordering
SENSOR=/home/chomkleoo/vestige/tripwire_lkm.ko
LIME=/home/chomkleoo/LiME/src/lime-$(uname -r).ko

mkdir -p "$OUT"
rm -f "$OUT"/*

rmmod lime 2>/dev/null
rmmod tripwire_lkm 2>/dev/null

dmesg -C
( ulimit -f 2097152; exec insmod "$LIME" path="$OUT/lime_before_sensor.lime" format=lime ) >"$OUT/insmod.log" 2>&1 &
ipid=$!
sleep 2
echo "sensor load at $(date +%s.%N), dump pid $ipid"
insmod "$SENSOR" block_modules=0 poison=1 deceive=1 loud=1
echo "sensor rc=$?"
wait "$ipid"
echo "lime rc=$?"
rmmod lime 2>/dev/null
dmesg > "$OUT/lime_before_sensor.dmesg" 2>/dev/null
ls -l "$OUT/lime_before_sensor.lime"
echo "done"
