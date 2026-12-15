// The page of `lab browse`. It speaks the protocol browse.go describes:
// it posts the browser's video capabilities, then takes one run after the
// other, answers the lab's offer, shows what arrives, reads the strip of
// every picture, posts the canvas 200 and 1,000 ms after each card first
// shows, and posts what it saw once the lab says the stream is over.
'use strict';

const session = new URLSearchParams(location.search).get('s');

// The strip of boundary 3: 32 cells of 16x16 pixels in the top 16 rows,
// 24 bits of frame number and 8 of card number, most significant first.
const STRIP_CELLS = 32;
const STRIP_CELL = 16;
const STRIP_FRAME_BITS = 24;
const CARD_COUNT = 3;
const CAPTURE_TIMES = [200, 1000];
const MAX_ERRORS = 20;
// GATHER_WAIT bounds the wait for the page's ICE gathering, in ms.
const GATHER_WAIT = 10000;

// The image types of the picture channel's format byte (tiles.go).
const TILE_TYPES = {1: 'image/jpeg', 2: 'image/png', 3: 'image/webp'};
const TILE_HEADER = 20;
const TILE_END_OF_FRAME = 1;

// Errors outside a run, posted with the next run's end.
const pageErrors = [];

// Gone is the lab's 410: the session or the run is over, and the page
// stops.
class Gone extends Error {}

function describe(err) {
  if (err instanceof Error) {
    return err.name + ': ' + err.message;
  }
  return String(err);
}

function noteError(list, message) {
  if (list.length < MAX_ERRORS) {
    list.push(message);
  }
}

window.addEventListener('error', (e) => noteError(pageErrors, 'error: ' + e.message));
window.addEventListener('unhandledrejection', (e) => noteError(pageErrors, 'unhandled rejection: ' + describe(e.reason)));

function status(text) {
  document.getElementById('status').textContent = text;
}

function delay(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function request(method, path, query, body, type) {
  const params = new URLSearchParams(Object.assign({s: session}, query || {}));
  const init = {method: method, cache: 'no-store'};
  if (body !== undefined) {
    init.body = body;
    init.headers = {'Content-Type': type};
  }
  const resp = await fetch(path + '?' + params.toString(), init);
  if (resp.status === 410) {
    throw new Gone(method + ' ' + path + ': gone');
  }
  if (!resp.ok) {
    throw new Error(method + ' ' + path + ': ' + resp.status + ' ' + (await resp.text()));
  }
  return resp;
}

function postJSON(path, query, value) {
  return request('POST', path, query, JSON.stringify(value), 'application/json');
}

// poll asks a long poll again while the lab answers {"again": true}, and
// after a failed request, which a browser's own request timeout can cause.
async function poll(path, query) {
  let failures = 0;
  for (;;) {
    let reply;
    try {
      reply = await (await request('GET', path, query)).json();
    } catch (err) {
      if (err instanceof Gone || ++failures > 30) {
        throw err;
      }
      await delay(500);
      continue;
    }
    if (!reply.again) {
      return reply;
    }
  }
}

// readStrip reads frame and card number from the canvas the way
// scene.go's readStrip does: the mean luma of the central 8x8 pixels of a
// cell is black below 96 and white from 160; a cell in between makes the
// picture unreadable, and null is returned.
function readStrip(ctx) {
  const width = STRIP_CELLS * STRIP_CELL;
  const pix = ctx.getImageData(0, 0, width, STRIP_CELL).data;
  let frame = 0;
  let card = 0;
  for (let i = 0; i < STRIP_CELLS; i++) {
    let sum = 0;
    for (let y = 4; y < 12; y++) {
      for (let x = i * STRIP_CELL + 4; x < i * STRIP_CELL + 12; x++) {
        const o = (y * width + x) * 4;
        sum += Math.floor((299 * pix[o] + 587 * pix[o + 1] + 114 * pix[o + 2]) / 1000);
      }
    }
    const mean = Math.floor(sum / 64);
    let bit;
    if (mean < 96) {
      bit = 0;
    } else if (mean >= 160) {
      bit = 1;
    } else {
      return null;
    }
    if (i < STRIP_FRAME_BITS) {
      frame = frame * 2 + bit;
    } else {
      card = card * 2 + bit;
    }
  }
  return {frame: frame, card: card};
}

function canvasPNG(canvas) {
  return new Promise((resolve, reject) => {
    canvas.toBlob((blob) => (blob ? resolve(blob) : reject(new Error('toBlob gave no picture'))), 'image/png');
  });
}

// Run is one run on the page: the canvas the pictures are copied or
// painted to, and what the page reports at the end.
class Run {
  constructor(job) {
    this.id = job.run;
    this.kind = job.kind;
    this.canvas = document.createElement('canvas');
    this.canvas.width = job.width;
    this.canvas.height = job.height;
    this.ctx = this.canvas.getContext('2d', {alpha: false, willReadFrequently: true});
    this.frames = [];
    this.errors = [];
    this.captures = [];
    this.cardsSeen = new Set();
    this.decoder = '';
    this.painting = Promise.resolve();
    this.stopped = false;
    this.video = null;
  }

  query() {
    return {run: this.id};
  }

  note(message) {
    noteError(this.errors, message);
  }

  // picture records the picture the canvas now shows, and schedules the
  // captures of a card it shows for the first time.
  picture() {
    // The lab stamps what it sends with the system clock, which Date.now
    // reads too. performance.timeOrigin + performance.now() follows a
    // monotonic clock instead and drifted from the system clock by more
    // than 100 ms on macos-latest, which made latencies negative.
    const t = Date.now();
    const strip = readStrip(this.ctx);
    if (strip === null) {
      return;
    }
    this.frames.push([strip.frame, t]);
    if (strip.card < CARD_COUNT && !this.cardsSeen.has(strip.card)) {
      this.cardsSeen.add(strip.card);
      for (const at of CAPTURE_TIMES) {
        this.captures.push(this.capture(strip.card, at));
      }
    }
  }

  async capture(card, at) {
    await delay(at);
    try {
      const blob = await canvasPNG(this.canvas);
      await request('POST', '/capture', {run: this.id, card: card, at: at}, blob, 'image/png');
    } catch (err) {
      if (err instanceof Gone) {
        throw err;
      }
      this.note('capture of card ' + card + ' at ' + at + ' ms: ' + describe(err));
    }
  }

  // showVideo plays the track in a muted inline video element and copies
  // every frame unscaled to the canvas.
  showVideo(track) {
    if (this.video !== null) {
      return;
    }
    const video = document.createElement('video');
    video.muted = true;
    video.playsInline = true;
    video.autoplay = true;
    video.setAttribute('muted', '');
    video.setAttribute('playsinline', '');
    video.srcObject = new MediaStream([track]);
    document.body.appendChild(video);
    this.video = video;
    const onFrame = () => {
      if (this.stopped) {
        return;
      }
      try {
        if (video.videoWidth > 0 && (this.canvas.width !== video.videoWidth || this.canvas.height !== video.videoHeight)) {
          this.canvas.width = video.videoWidth;
          this.canvas.height = video.videoHeight;
        }
        this.ctx.drawImage(video, 0, 0);
        this.picture();
      } catch (err) {
        this.note('frame: ' + describe(err));
      }
      video.requestVideoFrameCallback(onFrame);
    };
    if (typeof video.requestVideoFrameCallback !== 'function') {
      this.note('requestVideoFrameCallback is missing');
      return;
    }
    video.requestVideoFrameCallback(onFrame);
    video.play().catch((err) => this.note('play: ' + describe(err)));
  }

  // receiveTiles joins the chunks of each rectangle, decodes it, and
  // paints it once it and every rectangle before it are decoded, frames
  // strictly in order; the strip is read once the last rectangle of a
  // frame is painted. Safari 27.2 left most rectangles of a frame black,
  // without an error, while a frame's rectangles were all decoded first
  // and painted together at its end.
  receiveTiles(channel) {
    channel.binaryType = 'arraybuffer';
    let head = null;
    let chunks = [];
    channel.onmessage = (event) => {
      try {
        const buf = event.data;
        const h = parseTileHeader(buf);
        if (h.chunk === 0) {
          head = h;
          chunks = [];
        } else if (head === null || h.frame !== head.frame || h.chunk !== head.next ||
                   h.x !== head.x || h.y !== head.y || h.chunks !== head.chunks) {
          throw new Error('frame ' + h.frame + ': chunk ' + h.chunk + ' out of order');
        }
        head.next = h.chunk + 1;
        chunks.push(new Uint8Array(buf, TILE_HEADER));
        if (h.chunk + 1 < h.chunks) {
          return;
        }
        const blob = new Blob(chunks, {type: h.type});
        chunks = [];
        head = null;
        this.decoder = 'createImageBitmap ' + h.type;
        const decoded = createImageBitmap(blob);
        const frame = h.frame;
        const x = h.x;
        const y = h.y;
        const last = h.end;
        this.painting = this.painting
          .then(() => decoded)
          .then((bitmap) => {
            if (!this.stopped) {
              this.ctx.drawImage(bitmap, x, y);
            }
            bitmap.close();
            if (last && !this.stopped) {
              this.picture();
            }
          })
          .catch((err) => this.note('tiles of frame ' + frame + ': ' + describe(err)));
      } catch (err) {
        this.note('tiles: ' + describe(err));
      }
    };
  }

  // settle waits for the frames still being painted and for every capture,
  // including those a late first picture of a card scheduled meanwhile.
  async settle() {
    await this.painting;
    for (;;) {
      const n = this.captures.length;
      await Promise.all(this.captures);
      if (this.captures.length === n) {
        return;
      }
    }
  }

  stop() {
    this.stopped = true;
    if (this.video !== null) {
      this.video.pause();
      this.video.srcObject = null;
      this.video.remove();
    }
  }
}

// parseTileHeader reads the 20-byte big-endian header of a picture
// channel message, as tiles.go's parseTileMessage does.
function parseTileHeader(buf) {
  if (!(buf instanceof ArrayBuffer) || buf.byteLength < TILE_HEADER) {
    throw new Error('message shorter than its header');
  }
  const v = new DataView(buf);
  if (v.getUint8(0) !== 0x50 || v.getUint8(1) !== 0x31) {
    throw new Error('message does not start with P1');
  }
  const type = TILE_TYPES[v.getUint8(2)];
  if (type === undefined) {
    throw new Error('unknown format ' + v.getUint8(2));
  }
  const h = {
    type: type,
    end: (v.getUint8(3) & TILE_END_OF_FRAME) !== 0,
    frame: v.getUint32(4),
    x: v.getUint16(8),
    y: v.getUint16(10),
    width: v.getUint16(12),
    height: v.getUint16(14),
    chunk: v.getUint16(16),
    chunks: v.getUint16(18),
  };
  if (h.chunk >= h.chunks) {
    throw new Error('chunk ' + h.chunk + ' of ' + h.chunks);
  }
  return h;
}

// gathered waits until the page's ICE gathering is complete, and reports
// whether it completed within ms. The lab ignores the page's candidates,
// whose addresses are .local names, and learns the browser's address from
// its checks, so an answer sent without them still connects; a gathering
// that never completes would otherwise cost every run its end timeout.
function gathered(pc, ms) {
  return new Promise((resolve) => {
    let timer = null;
    const check = () => {
      if (pc.iceGatheringState === 'complete') {
        pc.removeEventListener('icegatheringstatechange', check);
        clearTimeout(timer);
        resolve(true);
      }
    };
    timer = setTimeout(() => {
      pc.removeEventListener('icegatheringstatechange', check);
      resolve(false);
    }, ms);
    pc.addEventListener('icegatheringstatechange', check);
    check();
  });
}

// inboundStats returns the getStats() values of the video receiver.
async function inboundStats(pc) {
  const out = {};
  const report = await pc.getStats();
  report.forEach((s) => {
    if (s.type !== 'inbound-rtp' || (s.kind !== 'video' && s.mediaType !== 'video')) {
      return;
    }
    out.frames_decoded = s.framesDecoded;
    out.frames_dropped = s.framesDropped;
    out.freeze_count = s.freezeCount;
    out.decoder_implementation = s.decoderImplementation;
    out.power_efficient_decoder = s.powerEfficientDecoder;
    out.nack_count = s.nackCount;
    out.pli_count = s.pliCount;
  });
  return out;
}

async function runJob(job) {
  const run = new Run(job);
  const pc = new RTCPeerConnection({iceServers: []});
  try {
    pc.ontrack = (event) => run.showVideo(event.track);
    pc.ondatachannel = (event) => {
      if (event.channel.label === 'picture') {
        run.receiveTiles(event.channel);
      }
    };
    let answer;
    try {
      await pc.setRemoteDescription(job.offer);
      await pc.setLocalDescription(await pc.createAnswer());
      if (!(await gathered(pc, GATHER_WAIT))) {
        run.note('ICE gathering not complete after ' + GATHER_WAIT + ' ms (state ' + pc.iceGatheringState + '); answered with the candidates gathered so far');
      }
      answer = {type: 'answer', sdp: pc.localDescription.sdp};
    } catch (err) {
      answer = {error: describe(err)};
    }
    status('run ' + run.id + ': answered');
    await postJSON('/answer', run.query(), answer);
    const reply = await poll('/wait', run.query());
    if (reply.abort) {
      status('run ' + run.id + ': ' + reply.abort);
      return;
    }
    status('run ' + run.id + ': stream over');
    await run.settle();
    let stats = {};
    if (run.kind === 'video') {
      try {
        stats = await inboundStats(pc);
      } catch (err) {
        run.note('getStats: ' + describe(err));
      }
    } else {
      stats.decoder_implementation = run.decoder;
    }
    run.stop();
    const errors = run.errors.concat(pageErrors.splice(0));
    await postJSON('/end', run.query(), {frames: run.frames, stats: stats, errors: errors});
  } finally {
    run.stop();
    pc.close();
  }
}

async function main() {
  let codecs = [];
  try {
    const caps = RTCRtpReceiver.getCapabilities('video');
    codecs = caps.codecs.map((c) => ({mime_type: c.mimeType, clock_rate: c.clockRate || 0, sdp_fmtp_line: c.sdpFmtpLine || ''}));
  } catch (err) {
    noteError(pageErrors, 'getCapabilities: ' + describe(err));
  }
  await postJSON('/capabilities', null, {user_agent: navigator.userAgent, codecs: codecs});
  for (;;) {
    status('waiting for a run');
    const job = await poll('/next', null);
    if (job.done) {
      status('done');
      return;
    }
    status('run ' + job.run + ': ' + job.kind);
    await runJob(job);
  }
}

main().catch((err) => status('stopped: ' + describe(err)));
