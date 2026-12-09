#!/bin/sh
# Eclipse synthetic camera publisher.
# 1) Generates synthetic H.264 clips once (FFmpeg test patterns; NO real footage).
# 2) Publishes each camera's main+sub clip to MediaMTX in a loop with stream copy (no live encoding).
set -eu
N="${SIM_CAMERAS:-18}"
HOST="${SIM_RTSP_HOST:-simulator-rtsp}"
OUT=/clips
FONT=/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf
mkdir -p "$OUT"

gen() { # id stream size bitrate hue
  f="$OUT/sim$1-$2.mkv"
  [ -s "$f" ] && return 0
  echo "generating $f"
  ffmpeg -hide_banner -loglevel error -y -f lavfi \
    -i "testsrc2=size=$3:rate=20,hue=h=$5,drawtext=fontfile=$FONT:text='SYNTHETIC CAM $1 · $2':fontsize=h/14:fontcolor=white:box=1:boxcolor=black@0.55:boxborderw=8:x=w*0.04:y=h*0.06,drawtext=fontfile=$FONT:text='No real footage · loop %{pts\:hms}':fontsize=h/22:fontcolor=white:box=1:boxcolor=black@0.55:boxborderw=6:x=w*0.04:y=h*0.86" \
    -t 30 -c:v libx264 -preset veryfast -tune zerolatency -profile:v baseline -bf 0 -g 20 -keyint_min 20 -sc_threshold 0 \
    -b:v "$4" -maxrate "$4" -bufsize "$4" -pix_fmt yuv420p "$f.tmp.mkv"
  mv "$f.tmp.mkv" "$f"
}

i=1
while [ "$i" -le "$N" ]; do
  id=$(printf %02d "$i")
  gen "$id" main 1280x720 1200k $((i * 20))
  gen "$id" sub 640x360 300k $((i * 20))
  i=$((i + 1))
done
echo "clips ready"

publish() { # id
  while true; do
    ffmpeg -hide_banner -loglevel error -re -stream_loop -1 -i "$OUT/sim$1-main.mkv" -re -stream_loop -1 -i "$OUT/sim$1-sub.mkv" \
      -map 0:v -c copy -f rtsp -rtsp_transport tcp "rtsp://$HOST:8554/sim$1/stream1" \
      -map 1:v -c copy -f rtsp -rtsp_transport tcp "rtsp://$HOST:8554/sim$1/stream2" || true
    echo "publisher sim$1 exited; restarting in 2s"
    sleep 2
  done
}

i=1
while [ "$i" -le "$N" ]; do
  publish "$(printf %02d "$i")" &
  i=$((i + 1))
done
wait
