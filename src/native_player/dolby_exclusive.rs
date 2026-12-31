//! WASAPI exclusive output for Apple Music Web Dolby modes that do not fit the
//! shared-mode stereo path:
//!
//! - Speaker mode: direct 7.1.4 PCM (12 channels, 48 kHz, 64 ms exclusive buffer).
//! - Passthrough mode: raw E-AC-3 access units encapsulated in IEC 61937 bursts
//!   over a 192 kHz / 16-bit / 2-channel Dolby Digital Plus link.
//!
//! All open failures are classified into clear user-facing messages (busy,
//! exclusive not allowed, unsupported format/sample rate, lost device, ...).

use super::*;
use crate::ogg_decoder::{BuiltinAudioReader, OggReadChunk};
use std::sync::atomic::AtomicBool;
use windows::core::{HRESULT, PCWSTR};
use windows::Win32::Media::Audio::{
    AUDCLNT_E_BUFFER_SIZE_NOT_ALIGNED, AUDCLNT_E_DEVICE_IN_USE,
    AUDCLNT_E_EXCLUSIVE_MODE_NOT_ALLOWED, AUDCLNT_E_UNSUPPORTED_FORMAT,
    AUDCLNT_SHAREMODE_EXCLUSIVE, AUDCLNT_STREAMFLAGS_EVENTCALLBACK, IAudioRenderClient,
    WAVEFORMATEX, WAVEFORMATEXTENSIBLE_0,
};
use windows::Win32::System::Threading::CreateEventW;

const HNS_PER_MS: i64 = 10_000;
const SPEAKER_MASK_7_1_4: u32 = 0x2D63F;
const SPEAKER_SAMPLE_RATE: u32 = 48_000;
const SPEAKER_CHANNELS: usize = 12;
const SPEAKER_BUFFER_MS: u32 = 64;
const PASSTHROUGH_RATE: u32 = 192_000;
const PASSTHROUGH_CHANNELS: usize = 2;
const PASSTHROUGH_BURST_FRAMES: u32 = 6144; // 32 ms at 192 kHz = one 1536-sample E-AC-3 AU
const PASSTHROUGH_BURST_BYTES: usize = 24_576;
const PASSTHROUGH_BUFFER_MS: u32 = 64; // exactly two 32 ms bursts
const PCM_SUBTYPE: GUID = GUID::from_u128(0x00000001_0000_0010_8000_00aa00389b71);
const SUBTYPE_DD_PLUS: GUID = GUID::from_u128(0x0000000a_0cea_0010_8000_00aa00389b71);
const SUBTYPE_DD_PLUS_ATMOS: GUID = GUID::from_u128(0x0000010a_0cea_0010_8000_00aa00389b71);
const FLOAT_SUBTYPE: GUID = GUID::from_u128(0x00000003_0000_0010_8000_00aa00389b71);
const E_INVALIDARG_HR: HRESULT = HRESULT(0x8007_0057_u32 as i32);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DolbyExclusiveKind {
    Speaker,
    Passthrough,
}

#[derive(Clone, Copy, Debug)]
struct DeviceFormat {
    container_bytes: usize,
    valid_bits: u16,
    is_float: bool,
}

struct DolbySink {
    device_id: String,
    client: IAudioClient,
    render: IAudioRenderClient,
    clock: (IAudioClock, u64),
    event: EventHandleGuard,
    buf_frames: u32,
    bytes_per_frame: usize,
    format: DeviceFormat,
    link_rate: u32,
    out_channels: usize,
}

impl DolbySink {
    unsafe fn played_frames(&self) -> u64 {
        let mut pos = 0u64;
        if self.clock.0.GetPosition(&mut pos, None).is_err() {
            return 0;
        }
        pos
    }

    unsafe fn played_sec(&self) -> f64 {
        self.played_frames() as f64 / self.link_rate.max(1) as f64
    }
}

fn hns(ms: u32) -> i64 {
    i64::from(ms) * HNS_PER_MS
}

fn over(stop: &AtomicBool, gen: u64) -> bool {
    stop.load(Ordering::Acquire) || super::PLAY_SESSION_GEN.load(Ordering::Acquire) != gen
}

fn device_error(text: String) -> WorkerError {
    WorkerError::device(text)
}

fn format_unsupported_text(kind: DolbyExclusiveKind, required: &str) -> String {
    let zh = match kind {
        DolbyExclusiveKind::Speaker => {
            format!("扬声器模式输出失败：当前输出设备不支持 {required} 独占播放。请确认已在 Windows 声音设置中将该设备配置为 7.1.4 扬声器，并允许独占控制。")
        }
        DolbyExclusiveKind::Passthrough => {
            format!("杜比直通输出失败：当前输出设备不支持 {required} 独占播放。请确认通过 HDMI/DisplayPort 连接支持 Dolby Digital Plus / Atmos 的解码器，并允许独占控制。")
        }
    };
    let other = match kind {
        DolbyExclusiveKind::Speaker => [
            format!("揚聲器模式輸出失敗：目前輸出裝置不支援 {required} 獨佔播放。請確認已在 Windows 音效設定中將該裝置設定為 7.1.4 揚聲器，並允許獨佔控制。"),
            format!("Speaker mode failed: this output device does not support {required} in exclusive mode. Configure it as 7.1.4 speakers in Windows Sound settings and allow exclusive control."),
            format!("スピーカーモード出力エラー：この出力デバイスは {required} の排他再生に対応していません。Windows のサウンド設定で 7.1.4 スピーカーに設定し、排他制御を許可してください。"),
            format!("스피커 모드 출력 실패: 이 출력 장치는 {required} 단독 재생을 지원하지 않습니다. Windows 소리 설정에서 7.1.4 스피커로 구성하고 단독 제어를 허용하십시오."),
        ],
        DolbyExclusiveKind::Passthrough => [
            format!("杜比直通輸出失敗：目前輸出裝置不支援 {required} 獨佔播放。請確認透過 HDMI/DisplayPort 連接支援 Dolby Digital Plus / Atmos 的解碼器，並允許獨佔控制。"),
            format!("Dolby passthrough failed: this output device does not support {required} in exclusive mode. Connect a Dolby Digital Plus / Atmos receiver over HDMI/DisplayPort and allow exclusive control."),
            format!("Dolby パススルー出力エラー：この出力デバイスは {required} の排他再生に対応していません。HDMI/DisplayPort で Dolby Digital Plus / Atmos 対応レシーバーを接続し、排他制御を許可してください。"),
            format!("Dolby 패스스루 출력 실패: 이 출력 장치는 {required} 단독 재생을 지원하지 않습니다. HDMI/DisplayPort로 Dolby Digital Plus / Atmos 리시버를 연결하고 단독 제어를 허용하십시오."),
        ],
    };
    super::bitperfect::l10n(&zh, [
        other[0].as_str(),
        other[1].as_str(),
        other[2].as_str(),
        other[3].as_str(),
    ])
}

fn unsupported_text(kind: DolbyExclusiveKind) -> String {
    match kind {
        DolbyExclusiveKind::Speaker => format_unsupported_text(
            kind,
            "7.1.4 / 7.1 扬声器 PCM（48 kHz / 12 或 8 声道）",
        ),
        DolbyExclusiveKind::Passthrough => format_unsupported_text(
            kind,
            "Dolby Digital Plus IEC 61937 直通（192 kHz / 16-bit / 2 声道）",
        ),
    }
}

fn classify_open_error(_kind: DolbyExclusiveKind, hr: HRESULT, fallback: &str) -> String {
    if hr == AUDCLNT_E_DEVICE_IN_USE {
        super::bitperfect::msg_device_busy()
    } else if hr == AUDCLNT_E_EXCLUSIVE_MODE_NOT_ALLOWED {
        super::bitperfect::msg_exclusive_not_allowed()
    } else {
        super::bitperfect::describe_hresult(
            hr,
            fallback,
            [
                fallback,
                fallback,
                fallback,
                fallback,
            ],
        )
    }
}

fn speaker_wave_format(channels: usize, fmt: DeviceFormat) -> WAVEFORMATEXTENSIBLE {
    let block_align = (channels * fmt.container_bytes) as u16;
    let mask = if channels == 12 { SPEAKER_MASK_7_1_4 } else { 0x63F };
    WAVEFORMATEXTENSIBLE {
        Format: WAVEFORMATEX {
            wFormatTag: super::WAVE_FORMAT_EXTENSIBLE_TAG as u16,
            nChannels: channels as u16,
            nSamplesPerSec: SPEAKER_SAMPLE_RATE,
            nAvgBytesPerSec: SPEAKER_SAMPLE_RATE * block_align as u32,
            nBlockAlign: block_align,
            wBitsPerSample: (fmt.container_bytes * 8) as u16,
            cbSize: 22,
        },
        Samples: WAVEFORMATEXTENSIBLE_0 {
            wValidBitsPerSample: fmt.valid_bits,
        },
        dwChannelMask: mask,
        SubFormat: if fmt.is_float {
            FLOAT_SUBTYPE
        } else {
            PCM_SUBTYPE
        },
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
struct WfxIec61937 {
    format_ext: WAVEFORMATEXTENSIBLE,
    dw_encoded_samples_per_sec: u32,
    dw_encoded_channel_count: u32,
    dw_average_bytes_per_sec: u32,
}

fn passthrough_wave_format(atmos_guid: bool, encoded_channels: u32) -> WfxIec61937 {
    let block_align = (PASSTHROUGH_CHANNELS * 2) as u16;
    WfxIec61937 {
        format_ext: WAVEFORMATEXTENSIBLE {
            Format: WAVEFORMATEX {
                wFormatTag: super::WAVE_FORMAT_EXTENSIBLE_TAG as u16,
                nChannels: PASSTHROUGH_CHANNELS as u16,
                nSamplesPerSec: PASSTHROUGH_RATE,
                nAvgBytesPerSec: PASSTHROUGH_RATE * block_align as u32,
                nBlockAlign: block_align,
                wBitsPerSample: 16,
                cbSize: 34,
            },
            Samples: WAVEFORMATEXTENSIBLE_0 {
                wValidBitsPerSample: 16,
            },
            dwChannelMask: 0x3F, // KSAUDIO_SPEAKER_5POINT1
            SubFormat: if atmos_guid {
                SUBTYPE_DD_PLUS_ATMOS
            } else {
                SUBTYPE_DD_PLUS
            },
        },
        dw_encoded_samples_per_sec: SPEAKER_SAMPLE_RATE,
        dw_encoded_channel_count: encoded_channels,
        dw_average_bytes_per_sec: 0,
    }
}

unsafe fn try_open_client(
    dev: &IMMDevice,
    wfx: *const WAVEFORMATEX,
    link_rate: u32,
    buffer_ms: u32,
    bytes_per_frame: usize,
) -> Result<(IAudioClient, u32), (bool, String)> {
    let client: IAudioClient = dev
        .Activate(CLSCTX_ALL, None)
        .map_err(|e| (e.code() == AUDCLNT_E_DEVICE_IN_USE, classify_open_error(DolbyExclusiveKind::Speaker, e.code(), "激活输出设备失败")))?;
    let supported = client.IsFormatSupported(AUDCLNT_SHAREMODE_EXCLUSIVE, wfx, None);
    if supported.0 > 0 {
        return Err((false, String::new()));
    }
    if supported != HRESULT(0) {
        return Err((
            supported == AUDCLNT_E_DEVICE_IN_USE,
            if supported == AUDCLNT_E_UNSUPPORTED_FORMAT || supported == E_INVALIDARG_HR {
                String::new()
            } else {
                classify_open_error(DolbyExclusiveKind::Speaker, supported, "输出设备不支持该独占格式")
            },
        ));
    }
    let period_hns = hns(buffer_ms);
    let mut result = client.Initialize(
        AUDCLNT_SHAREMODE_EXCLUSIVE,
        AUDCLNT_STREAMFLAGS_EVENTCALLBACK,
        period_hns,
        period_hns,
        wfx,
        None,
    );
    if let Err(e) = result {
        if e.code() == AUDCLNT_E_BUFFER_SIZE_NOT_ALIGNED {
            let frames = client.GetBufferSize().unwrap_or(0);
            if frames > 0 {
                let aligned_hns = ((10_000_000u64 * frames as u64) / link_rate.max(1) as u64 + 500) as i64;
                let client: IAudioClient = dev
                    .Activate(CLSCTX_ALL, None)
                    .map_err(|e2| (false, classify_open_error(DolbyExclusiveKind::Speaker, e2.code(), "激活输出设备失败")))?;
                result = client.Initialize(
                    AUDCLNT_SHAREMODE_EXCLUSIVE,
                    AUDCLNT_STREAMFLAGS_EVENTCALLBACK,
                    aligned_hns,
                    aligned_hns,
                    wfx,
                    None,
                );
                let buf = client.GetBufferSize().map_err(|e2| {
                    (false, classify_open_error(DolbyExclusiveKind::Speaker, e2.code(), "读取对齐缓冲区失败"))
                })?;
                result.map_err(|e2| {
                    if e2.code() == AUDCLNT_E_UNSUPPORTED_FORMAT || e2.code() == E_INVALIDARG_HR {
                        (false, String::new())
                    } else {
                        (
                            e2.code() == AUDCLNT_E_DEVICE_IN_USE,
                            classify_open_error(
                                DolbyExclusiveKind::Speaker,
                                e2.code(),
                                "独占模式初始化失败",
                            ),
                        )
                    }
                })?;
                let _ = bytes_per_frame;
                return Ok((client, buf));
            }
        }
        if e.code() == AUDCLNT_E_UNSUPPORTED_FORMAT || e.code() == E_INVALIDARG_HR {
            return Err((false, String::new()));
        }
        return Err((
            e.code() == AUDCLNT_E_DEVICE_IN_USE,
            classify_open_error(DolbyExclusiveKind::Speaker, e.code(), "独占模式初始化失败"),
        ));
    }
    let buf = client
        .GetBufferSize()
        .map_err(|e| (false, classify_open_error(DolbyExclusiveKind::Speaker, e.code(), "读取设备缓冲区大小失败")))?;
    Ok((client, buf))
}

unsafe fn open_dolby_sink(
    enumerator: &IMMDeviceEnumerator,
    kind: DolbyExclusiveKind,
    gen: u64,
    stop: &AtomicBool,
) -> Result<DolbySink, WorkerError> {
    let dev = super::pick_output_endpoint(enumerator, super::chosen_output_id().as_deref())
        .map_err(|e| device_error(format!("无法选择输出设备：{e}")))?;
    let device_id = super::read_immdevice_id(&dev);
    let started = Instant::now();
    let mut speaker_channels = SPEAKER_CHANNELS;
    let (client, buf_frames, format, link_rate) = loop {
        let mut busy = false;
        let mut last_open_error: Option<String> = None;
        let mut chosen: Option<(IAudioClient, u32, DeviceFormat, u32)> = None;
        match kind {
            DolbyExclusiveKind::Speaker => {
                let formats = [
                    DeviceFormat {
                        container_bytes: 3,
                        valid_bits: 24,
                        is_float: false,
                    },
                    DeviceFormat {
                        container_bytes: 4,
                        valid_bits: 32,
                        is_float: true,
                    },
                    DeviceFormat {
                        container_bytes: 4,
                        valid_bits: 32,
                        is_float: false,
                    },
                ];
                'layout: for channels in [12usize, 8usize] {
                    for fmt in formats {
                        let wfx = speaker_wave_format(channels, fmt);
                        let ptr = &wfx as *const WAVEFORMATEXTENSIBLE as *const WAVEFORMATEX;
                        match try_open_client(
                            &dev,
                            ptr,
                            SPEAKER_SAMPLE_RATE,
                            SPEAKER_BUFFER_MS,
                            channels * fmt.container_bytes,
                        ) {
                            Ok((client, buf)) => {
                                chosen = Some((client, buf, fmt, SPEAKER_SAMPLE_RATE));
                                speaker_channels = channels;
                                break 'layout;
                            }
                            Err((is_busy, message)) => {
                                if is_busy {
                                    busy = true;
                                    break 'layout;
                                }
                                if !message.is_empty() {
                                    last_open_error = Some(message);
                                }
                            }
                        }
                    }
                }
            }
            DolbyExclusiveKind::Passthrough => {
                let candidates = [
                    (false, 8u32),
                    (false, 6u32),
                    (true, 8u32),
                    (true, 6u32),
                ];
                for (atmos, encoded_channels) in candidates {
                    let wfx = passthrough_wave_format(atmos, encoded_channels);
                    let ptr = &wfx as *const WfxIec61937 as *const WAVEFORMATEX;
                    match try_open_client(&dev, ptr, PASSTHROUGH_RATE, PASSTHROUGH_BUFFER_MS, 4) {
                        Ok((client, buf)) => {
                            let fmt = DeviceFormat {
                                container_bytes: 2,
                                valid_bits: 16,
                                is_float: false,
                            };
                            chosen = Some((client, buf, fmt, PASSTHROUGH_RATE));
                            break;
                        }
                        Err((is_busy, message)) => {
                            if is_busy {
                                busy = true;
                                break;
                            }
                            if !message.is_empty() {
                                last_open_error = Some(message);
                            }
                        }
                    }
                }
            }
        }
        if let Some((client, buf, fmt, rate)) = chosen {
            break (client, buf, fmt, rate);
        }
        if busy {
            if started.elapsed() >= Duration::from_millis(2500) || over(stop, gen) {
                return Err(device_error(super::bitperfect::msg_device_busy()));
            }
            thread::sleep(Duration::from_millis(50));
            continue;
        }
        if let Some(message) = last_open_error {
            return Err(device_error(message));
        }
        return Err(device_error(unsupported_text(kind)));
    };

    let handle = CreateEventW(None, false, false, PCWSTR::null())
        .map_err(|e| device_error(classify_open_error(kind, e.code(), "创建音频事件失败")))?;
    let event_guard = super::EventHandleGuard { handle };
    let _ = super::register_player_wake_event_for_gen(gen, event_guard.handle.0 as usize);
    client
        .SetEventHandle(event_guard.handle)
        .map_err(|e| device_error(classify_open_error(kind, e.code(), "设置音频事件失败")))?;
    let render: IAudioRenderClient = client
        .GetService()
        .map_err(|e| device_error(classify_open_error(kind, e.code(), "获取音频渲染接口失败")))?;
    let clock: IAudioClock = client
        .GetService()
        .map_err(|e| device_error(classify_open_error(kind, e.code(), "获取音频时钟接口失败")))?;
    let freq = clock
        .GetFrequency()
        .ok()
        .filter(|f| *f > 0)
        .ok_or_else(|| device_error("音频时钟频率无效".to_string()))?;
    let out_channels = match kind {
        DolbyExclusiveKind::Speaker => speaker_channels,
        DolbyExclusiveKind::Passthrough => PASSTHROUGH_CHANNELS,
    };
    let bytes_per_frame = out_channels * format.container_bytes;
    let bytes_per_frame = match kind {
        DolbyExclusiveKind::Speaker => bytes_per_frame,
        DolbyExclusiveKind::Passthrough => 4,
    };
    Ok(DolbySink {
        device_id,
        client,
        render,
        clock: (clock, freq),
        event: event_guard,
        buf_frames,
        bytes_per_frame,
        format,
        link_rate,
        out_channels,
    })
}

fn write_one_pcm_sample(value: f32, fmt: DeviceFormat, out: &mut Vec<u8>) {
    let value = value.clamp(-1.0, 1.0);
    if fmt.is_float {
        out.extend_from_slice(&value.to_le_bytes());
    } else if fmt.container_bytes == 3 {
        let quantized = (value * 8_388_607.0).round() as i32;
        let bytes = quantized.to_le_bytes();
        out.extend_from_slice(&bytes[..3]);
    } else if fmt.container_bytes == 2 {
        let quantized = (value * 32_767.0).round() as i16;
        out.extend_from_slice(&quantized.to_le_bytes());
    } else {
        let quantized = (value * 2_147_483_647.0).round() as i32;
        let quantized = if fmt.valid_bits <= 24 {
            quantized & !0xFF
        } else {
            quantized
        };
        out.extend_from_slice(&quantized.to_le_bytes());
    }
}

/// Converts 12-channel reader frames (7.1.4 canonical order) into the device
/// layout (12-channel 7.1.4 or 8-channel 7.1 with height fold-down).
fn fill_speaker_bytes(
    samples: &[f32],
    out_channels: usize,
    fmt: DeviceFormat,
    gain: f32,
    out: &mut Vec<u8>,
) {
    out.clear();
    const Q: f32 = std::f32::consts::FRAC_1_SQRT_2;
    for frame in samples.chunks_exact(SPEAKER_CHANNELS) {
        if out_channels == SPEAKER_CHANNELS {
            for &sample in frame {
                write_one_pcm_sample(sample * gain, fmt, out);
            }
        } else if out_channels == 8 {
            // Windows 7.1 order: FL FR FC LFE Lb Rb Ls Rs. Fold the four height
            // channels into their matching floor corners at -3 dB.
            let mapped = [
                frame[0] + Q * frame[8],
                frame[1] + Q * frame[9],
                frame[2],
                frame[3],
                frame[4] + Q * frame[10],
                frame[5] + Q * frame[11],
                frame[6],
                frame[7],
            ];
            for &sample in &mapped {
                write_one_pcm_sample(sample * gain, fmt, out);
            }
        } else {
            for channel in 0..out_channels.min(SPEAKER_CHANNELS) {
                write_one_pcm_sample(frame[channel] * gain, fmt, out);
            }
        }
    }
}

fn build_iec61937_burst(au: &[u8]) -> Result<Vec<u8>, String> {
    if au.len() > PASSTHROUGH_BURST_BYTES - 8 {
        return Err(format!(
            "E-AC-3 访问单元过大，无法装入 IEC 61937 帧（{} 字节）",
            au.len()
        ));
    }
    let payload_len = au.len() & !1;
    let mut burst = vec![0u8; PASSTHROUGH_BURST_BYTES];
    burst[0..2].copy_from_slice(&0xF872u16.to_le_bytes());
    burst[2..4].copy_from_slice(&0x4E1Fu16.to_le_bytes());
    // IEC 61937 data-type 21 = E-AC-3; data-type-dependent bits 0.
    burst[4..6].copy_from_slice(&0x0015u16.to_le_bytes());
    burst[6..8].copy_from_slice(&(payload_len as u16).to_le_bytes());
    let mut i = 0usize;
    while i + 1 < au.len().min(payload_len) {
        burst[8 + i] = au[i + 1];
        burst[8 + i + 1] = au[i];
        i += 2;
    }
    if payload_len < au.len() {
        burst[8 + payload_len] = au[au.len() - 1];
    }
    Ok(burst)
}

unsafe fn write_sink_frames(sink: &DolbySink, frames: u32, bytes: &[u8]) -> Result<(), HRESULT> {
    if frames == 0 {
        return Ok(());
    }
    let ptr = sink.render.GetBuffer(frames).map_err(|e| e.code())?;
    if ptr.is_null() {
        return Err(HRESULT(0x8000_4005_u32 as i32));
    }
    let expected = frames as usize * sink.bytes_per_frame;
    if bytes.len() != expected {
        let _ = sink.render.ReleaseBuffer(frames, 0);
        return Err(HRESULT(0x8007_0057_u32 as i32));
    }
    std::ptr::copy_nonoverlapping(bytes.as_ptr(), ptr, expected);
    sink.render.ReleaseBuffer(frames, 0).map_err(|e| e.code())
}

fn read_player_transport(gen: u64) -> (bool, Option<f64>) {
    if !super::PENDING_SEEK_ARMED.load(Ordering::Acquire) {
        return (super::NATIVE_PAUSED.load(Ordering::Acquire), None);
    }
    let Ok(mut g) = super::PLAYER.lock_timeout(super::PLAYER_LOCK_TIMEOUT, "dolby_exclusive::tick")
    else {
        return (super::NATIVE_PAUSED.load(Ordering::Acquire), None);
    };
    let sk = g.pending_seek_sec.take();
    super::PENDING_SEEK_ARMED.store(false, Ordering::Release);
    let paused = g.paused;
    drop(g);
    let _ = gen;
    (paused, sk)
}

fn current_volume_gain() -> f32 {
    let vol = f64::from_bits(super::SAVED_VOLUME_BITS.load(Ordering::Acquire));
    if vol.is_finite() {
        vol.clamp(0.0, 1.0) as f32
    } else {
        1.0
    }
}

fn clamp_seek(sec: f64, dur: f64) -> f64 {
    if !sec.is_finite() {
        return 0.0;
    }
    let max = if dur > 0.5 { (dur - 0.05).max(0.0) } else { sec };
    sec.clamp(0.0, max.max(0.0))
}

pub(super) fn render_dolby_exclusive_pass(
    source_url_or_path: &str,
    stream: &ResolvedAudioStream,
    cached_header: &(u64, Vec<u8>, usize),
    proxy_observed: Option<&Arc<Mutex<RangeProxyObserved>>>,
    initial_seek_sec: f64,
    gen: u64,
    stop: &AtomicBool,
) -> Result<PassEnd, WorkerError> {
    let kind = match crate::dolby_binaural::dolby_output_mode() {
        crate::dolby_binaural::DolbyOutputMode::Speaker => DolbyExclusiveKind::Speaker,
        crate::dolby_binaural::DolbyOutputMode::Passthrough => DolbyExclusiveKind::Passthrough,
        crate::dolby_binaural::DolbyOutputMode::Binaural => {
            return Err(String::from("内部错误：双耳模式不应进入独占输出").into());
        }
    };
    let _prio = unsafe { super::AudioThreadPriorityGuard::boost() };
    let com_ok = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED).is_ok() };
    struct ComGuard(bool);
    impl Drop for ComGuard {
        fn drop(&mut self) {
            if self.0 {
                unsafe { CoUninitialize() };
            }
        }
    }
    let _com = ComGuard(com_ok);

    let result = unsafe {
        match kind {
            DolbyExclusiveKind::Speaker => run_speaker(
                source_url_or_path,
                stream,
                cached_header,
                proxy_observed,
                initial_seek_sec,
                gen,
                stop,
            ),
            DolbyExclusiveKind::Passthrough => run_passthrough(
                source_url_or_path,
                stream,
                cached_header,
                proxy_observed,
                initial_seek_sec,
                gen,
                stop,
            ),
        }
    };
    match result {
        Ok(done) => {
            super::clear_dolby_status(gen);
            Ok(done)
        }
        Err(error) => {
            super::set_dolby_status(gen, &error.text);
            Err(error)
        }
    }
}

unsafe fn run_speaker(
    source_url_or_path: &str,
    stream: &ResolvedAudioStream,
    cached_header: &(u64, Vec<u8>, usize),
    proxy_observed: Option<&Arc<Mutex<RangeProxyObserved>>>,
    initial_seek_sec: f64,
    gen: u64,
    stop: &AtomicBool,
) -> Result<PassEnd, WorkerError> {
    crate::dolby_binaural::set_dolby_output_mode(crate::dolby_binaural::DolbyOutputMode::Speaker);
    let mut reader = crate::dolby_binaural::DolbyBinauralReader::open(source_url_or_path)
        .map_err(WorkerError::from)?;
    if let Some(clip) = stream.clip {
        reader = reader.with_clip(clip).map_err(WorkerError::from)?;
    }
    let dur = {
        let mut d = reader.file_dur_sec;
        if d <= 0.5 {
            if let Ok(g) = super::PLAYER.lock_timeout(super::PLAYER_LOCK_TIMEOUT, "dolby_exclusive::dur") {
                if g.duration_sec > 0.5 {
                    d = g.duration_sec;
                }
            }
        }
        d
    };
    super::publish_decoded_specs(
        gen,
        stream,
        cached_header,
        proxy_observed,
        (SPEAKER_SAMPLE_RATE, SPEAKER_CHANNELS as u16, Some(32)),
        dur,
        Some(&super::bitperfect::l10n(
            "杜比 7.1.4 扬声器",
            [
                "杜比 7.1.4 揚聲器",
                "Dolby 7.1.4 speakers",
                "Dolby 7.1.4 スピーカー",
                "Dolby 7.1.4 스피커",
            ],
        )),
    );
    let mut seek_base = if initial_seek_sec > 0.05 && initial_seek_sec.is_finite() {
        clamp_seek(initial_seek_sec, dur)
    } else {
        0.0
    };
    if seek_base > 0.0 {
        let _ = super::wait_growing_seek_ready(source_url_or_path, seek_base, stop, gen, true);
        if let Err(e) = reader.seek_to(seek_base) {
            return Err(WorkerError::from(e));
        }
    }
    let enumerator: IMMDeviceEnumerator = CoCreateInstance(&MMDeviceEnumerator, None, CLSCTX_ALL)
        .map_err(|e| device_error(format!("无法初始化音频设备枚举：{}", e.to_string())))?;
    let initial_paused = super::PLAYER
        .lock_timeout(super::PLAYER_LOCK_TIMEOUT, "dolby_exclusive::initial_paused")
        .map(|g| g.paused)
        .unwrap_or(false);
    let mut sink: Option<DolbySink> = None;
    let mut running = false;
    let mut last_pos = seek_base;
    let mut total_real_frames: u64 = 0;
    let mut eof = false;
    let mut pending: Vec<f32> = Vec::new();
    let mut pending_pos = 0usize;
    let mut staging: Vec<u8> = Vec::new();
    let mut last_sync = Instant::now();
    let mut last_dev_epoch = audio_viz::output_device_epoch();
    let mut last_dev_probe = Instant::now();
    let mut last_feed = Instant::now();
    let mut awaiting_onset = true;
    let mut settle_seq: Option<u64> = None;
    let mut paused_clock_synced = false;
    let _ = super::sync_audible_clock_to_player_ex(gen, seek_base, initial_paused, true, true, false);

    loop {
        if over(stop, gen) {
            break;
        }
        let (paused, seek_req) = read_player_transport(gen);
        if let Some(target) = seek_req {
            let target = clamp_seek(target, dur);
            if let Some(ref s) = sink {
                let _ = s.client.Stop();
                let _ = s.client.Reset();
            }
            running = false;
            eof = false;
            pending.clear();
            pending_pos = 0;
            total_real_frames = 0;
            last_pos = target;
            seek_base = target;
            let _ = super::wait_growing_seek_ready(source_url_or_path, target, stop, gen, true);
            if let Err(e) = reader.seek_to(target) {
                return Err(WorkerError::from(e));
            }
            if let Some(ref s) = sink {
                let _ = s.client.Reset();
            }
            let _ = super::sync_audible_clock_and_settle_seek(
                gen,
                target,
                paused,
                true,
                true,
                !paused,
                &mut settle_seq,
            );
        }
        if paused {
            if running || sink.is_some() {
                if let Some(ref s) = sink {
                    let pos = s.played_sec();
                    last_pos = (seek_base + pos).min(if dur > 0.5 { dur } else { f64::MAX });
                    let _ = s.client.Stop();
                }
                sink = None;
                running = false;
                awaiting_onset = true;
                let _ = super::sync_audible_clock_to_player(gen, last_pos, true, true, true);
                paused_clock_synced = true;
            } else if !paused_clock_synced {
                let _ = super::sync_audible_clock_to_player(gen, last_pos, true, true, true);
                paused_clock_synced = true;
            }
            thread::sleep(Duration::from_millis(10));
            continue;
        }
        paused_clock_synced = false;

        if sink.is_none() {
            if let Err(e) = reader.seek_to(last_pos.max(0.0)) {
                return Err(WorkerError::from(e));
            }
            seek_base = last_pos.max(0.0);
            eof = false;
            pending.clear();
            pending_pos = 0;
            total_real_frames = 0;
            running = false;
            awaiting_onset = true;
            sink = Some(match open_dolby_sink(&enumerator, DolbyExclusiveKind::Speaker, gen, stop) {
                Ok(sink) => sink,
                Err(_) if over(stop, gen) => return Ok(PassEnd::Done),
                Err(error) => return Err(error),
            });
            last_dev_epoch = audio_viz::output_device_epoch();
            last_dev_probe = Instant::now();
            let desc = format!(
                "杜比扬声器独占输出 · 48 kHz / {}-bit / {} ch {}",
                sink.as_ref().map_or(24, |s| s.format.container_bytes * 8),
                sink.as_ref().map_or(12, |s| s.out_channels),
                if sink.as_ref().is_some_and(|s| s.out_channels == 8) {
                    "（7.1，顶部声道已折叠）"
                } else {
                    "（7.1.4）"
                }
            );
            super::set_dolby_status(gen, &desc);
        }

        // Device switch / disconnect handling while active.
        let epoch_now = audio_viz::output_device_epoch();
        if epoch_now != last_dev_epoch || last_dev_probe.elapsed() >= Duration::from_millis(650) {
            last_dev_epoch = epoch_now;
            last_dev_probe = Instant::now();
            if let Some(ref s) = sink {
                if let Some(want) = super::wanted_output_id(&enumerator, super::chosen_output_id().as_deref()) {
                    if want != s.device_id {
                        last_pos = if running {
                            (seek_base + s.played_sec()).min(if dur > 0.5 { dur } else { f64::MAX })
                        } else {
                            seek_base
                        };
                        let _ = s.client.Stop();
                        sink = None;
                        running = false;
                        continue;
                    }
                }
            }
        }

        let gain = current_volume_gain();
        if !running {
            let s = sink.as_ref().unwrap();
            let padding = match s.client.GetCurrentPadding() {
                Ok(p) => p,
                Err(e) => {
                    return Err(device_error(classify_open_error(
                        DolbyExclusiveKind::Speaker,
                        e.code(),
                        "读取设备缓冲区状态失败",
                    )));
                }
            };
            let free = s.buf_frames.saturating_sub(padding);
            let mut written = 0u32;
            while written < free {
                if pending_pos >= pending.len() {
                    pending.clear();
                    pending_pos = 0;
                    if eof {
                        break;
                    }
                    match reader.read_interleaved_f32(&mut pending) {
                        Ok(OggReadChunk::Data { frames, .. }) => {
                            if frames == 0 {
                                continue;
                            }
                        }
                        Ok(OggReadChunk::FormatChanged { .. }) => continue,
                        Ok(OggReadChunk::EndOfStream) => {
                            eof = true;
                            break;
                        }
                        Err(e) => return Err(WorkerError::from(e)),
                    }
                }
                let available_frames = (pending.len() - pending_pos) / SPEAKER_CHANNELS;
                let take = available_frames.min((free - written) as usize);
                if take == 0 {
                    break;
                }
                let slice = &pending[pending_pos..pending_pos + take * SPEAKER_CHANNELS];
                fill_speaker_bytes(slice, s.out_channels, s.format, gain, &mut staging);
                if let Err(hr) = write_sink_frames(s, take as u32, &staging) {
                    return Err(device_error(classify_open_error(
                        DolbyExclusiveKind::Speaker,
                        hr,
                        "写入音频数据失败",
                    )));
                }
                pending_pos += take * SPEAKER_CHANNELS;
                total_real_frames += take as u128 as u64;
                written += take as u32;
            }
            if written < free {
                // Pad with silence to complete the initial exclusive buffer (e.g. very short
                // previews or end-of-stream near the start), while still tracking real frames.
                let pad = free - written;
                let zero = vec![0.0f32; pad as usize * SPEAKER_CHANNELS];
                fill_speaker_bytes(&zero, s.out_channels, s.format, 0.0, &mut staging);
                if let Err(hr) = write_sink_frames(s, pad, &staging) {
                    return Err(device_error(classify_open_error(
                        DolbyExclusiveKind::Speaker,
                        hr,
                        "填充音频缓冲区失败",
                    )));
                }
            }
            if eof && total_real_frames == 0 {
                break;
            }
            if let Err(e) = s.client.Start() {
                return Err(device_error(classify_open_error(
                    DolbyExclusiveKind::Speaker,
                    e.code(),
                    "启动音频输出失败",
                )));
            }
            super::note_output_playing(Some(&s.device_id));
            let _ = super::sync_audible_clock_to_player_ex(
                gen,
                seek_base,
                false,
                true,
                true,
                false,
            );
            running = true;
            awaiting_onset = true;
            last_feed = Instant::now();
            continue;
        }

        let _ = WaitForSingleObject(sink.as_ref().unwrap().event.handle, 120);
        if over(stop, gen) {
            break;
        }
        let s = sink.as_ref().unwrap();
        let padding = match s.client.GetCurrentPadding() {
            Ok(p) => p,
            Err(e) => {
                return Err(device_error(classify_open_error(
                    DolbyExclusiveKind::Speaker,
                    e.code(),
                    "读取设备缓冲区状态失败",
                )));
            }
        };
        let free = s.buf_frames.saturating_sub(padding);
        if free == 0 {
            if last_feed.elapsed() > Duration::from_secs(3) && !super::PENDING_SEEK_ARMED.load(Ordering::Acquire) {
                return Err(device_error(super::bitperfect::msg_device_lost()));
            }
        } else {
            last_feed = Instant::now();
            let mut written = 0u32;
            while written < free {
                if pending_pos >= pending.len() {
                    pending.clear();
                    pending_pos = 0;
                    if eof {
                        break;
                    }
                    match reader.read_interleaved_f32(&mut pending) {
                        Ok(OggReadChunk::Data { frames, .. }) => {
                            if frames == 0 {
                                continue;
                            }
                        }
                        Ok(OggReadChunk::FormatChanged { .. }) => continue,
                        Ok(OggReadChunk::EndOfStream) => {
                            eof = true;
                            break;
                        }
                        Err(e) => return Err(WorkerError::from(e)),
                    }
                }
                let available_frames = (pending.len() - pending_pos) / SPEAKER_CHANNELS;
                let take = available_frames.min((free - written) as usize);
                if take == 0 {
                    break;
                }
                let slice = &pending[pending_pos..pending_pos + take * SPEAKER_CHANNELS];
                fill_speaker_bytes(slice, s.out_channels, s.format, gain, &mut staging);
                if let Err(hr) = write_sink_frames(s, take as u32, &staging) {
                    return Err(device_error(classify_open_error(
                        DolbyExclusiveKind::Speaker,
                        hr,
                        "写入音频数据失败",
                    )));
                }
                pending_pos += take * SPEAKER_CHANNELS;
                total_real_frames += take as u128 as u64;
                written += take as u32;
            }
            if written < free && eof {
                let pad = free - written;
                let zero = vec![0.0f32; pad as usize * SPEAKER_CHANNELS];
                fill_speaker_bytes(&zero, s.out_channels, s.format, 0.0, &mut staging);
                let _ = write_sink_frames(s, pad, &staging);
            }
        }
        let played = s.played_sec();
        last_pos = if dur > 0.5 {
            (seek_base + played).min(dur)
        } else {
            seek_base + played
        };
        let mut announced_near_end = false;
        super::handover::announce_when_near_end(gen, last_pos, dur, &mut announced_near_end);
        if awaiting_onset {
            if played > 0.001 {
                let _ = super::sync_audible_clock_and_settle_seek(
                    gen,
                    last_pos,
                    false,
                    true,
                    true,
                    true,
                    &mut settle_seq,
                );
                awaiting_onset = false;
                last_sync = Instant::now();
            }
        } else if last_sync.elapsed() >= Duration::from_millis(45) {
            let _ = super::sync_audible_clock_and_settle_seek(
                gen,
                last_pos,
                false,
                false,
                false,
                true,
                &mut settle_seq,
            );
            last_sync = Instant::now();
        }
        if eof {
            let played_frames = s.played_frames();
            if played_frames >= total_real_frames {
                let _ = s.client.Stop();
                super::dispatch_natural_eof(gen, stop);
                return Ok(PassEnd::Done);
            }
        }
    }
    if let Some(ref s) = sink {
        let _ = s.client.Stop();
    }
    Ok(PassEnd::Done)
}

unsafe fn run_passthrough(
    source_url_or_path: &str,
    stream: &ResolvedAudioStream,
    cached_header: &(u64, Vec<u8>, usize),
    proxy_observed: Option<&Arc<Mutex<RangeProxyObserved>>>,
    initial_seek_sec: f64,
    gen: u64,
    stop: &AtomicBool,
) -> Result<PassEnd, WorkerError> {
    let mut reader = crate::dolby_binaural::DolbyPassthroughReader::open(source_url_or_path)
        .map_err(WorkerError::from)?;
    let clip_start = stream.clip.map_or(0.0, |c| c.start_sec);
    let clip_duration = stream.clip.map(|c| c.duration_sec());
    let dur = clip_duration.unwrap_or(reader.duration_sec).max(0.0);
    super::publish_decoded_specs(
        gen,
        stream,
        cached_header,
        proxy_observed,
        (PASSTHROUGH_RATE, PASSTHROUGH_CHANNELS as u16, Some(16)),
        dur,
        Some(&super::bitperfect::l10n(
            "杜比直通",
            ["杜比直通", "Dolby passthrough", "Dolby パススルー", "Dolby 패스스루"],
        )),
    );
    let mut seek_base = if initial_seek_sec > 0.05 && initial_seek_sec.is_finite() {
        clamp_seek(initial_seek_sec, dur)
    } else {
        0.0
    };
    if seek_base > 0.0 {
        let _ = super::wait_growing_seek_ready(
            source_url_or_path,
            clip_start + seek_base,
            stop,
            gen,
            true,
        );
        reader
            .seek_to(clip_start + seek_base)
            .map_err(WorkerError::from)?;
    }
    let enumerator: IMMDeviceEnumerator = CoCreateInstance(&MMDeviceEnumerator, None, CLSCTX_ALL)
        .map_err(|e| device_error(format!("无法初始化音频设备枚举：{}", e.to_string())))?;
    // Probe route once so a missing/unroutable endpoint produces an immediate clear error.
    let mut sink: Option<DolbySink> = None;
    let mut running = false;
    let mut last_pos = seek_base;
    let mut emitted_content_frames: u64 = 0;
    let max_content_frames: Option<u64> = if dur > 0.5 {
        Some((dur * SPEAKER_SAMPLE_RATE as f64).round() as u64)
    } else {
        None
    };
    let mut eof = false;
    let mut queued_burst: Option<Vec<u8>> = None;
    let mut burst_pos = 0usize;
    let mut total_real_frames: u64 = 0;
    let mut last_sync = Instant::now();
    let mut last_dev_epoch = audio_viz::output_device_epoch();
    let mut last_dev_probe = Instant::now();
    let mut last_feed = Instant::now();
    let mut awaiting_onset = true;
    let mut settle_seq: Option<u64> = None;
    let mut paused_clock_synced = false;
    let _ = super::sync_audible_clock_to_player_ex(gen, seek_base, false, true, true, false);

    loop {
        if over(stop, gen) {
            break;
        }
        let (paused, seek_req) = read_player_transport(gen);
        if let Some(target) = seek_req {
            let target = clamp_seek(target, dur);
            if let Some(ref s) = sink {
                let _ = s.client.Stop();
                let _ = s.client.Reset();
            }
            running = false;
            eof = false;
            queued_burst = None;
            burst_pos = 0;
            emitted_content_frames = (target * SPEAKER_SAMPLE_RATE as f64).round() as u64;
            total_real_frames = 0;
            last_pos = target;
            seek_base = target;
            let _ = super::wait_growing_seek_ready(
                source_url_or_path,
                clip_start + target,
                stop,
                gen,
                true,
            );
            reader
                .seek_to(clip_start + target)
                .map_err(WorkerError::from)?;
            if let Some(ref s) = sink {
                let _ = s.client.Reset();
            }
            let _ = super::sync_audible_clock_and_settle_seek(
                gen,
                target,
                paused,
                true,
                true,
                !paused,
                &mut settle_seq,
            );
        }
        if paused {
            if running || sink.is_some() {
                if let Some(ref s) = sink {
                    last_pos = (seek_base + s.played_sec()).min(if dur > 0.5 { dur } else { f64::MAX });
                    let _ = s.client.Stop();
                }
                sink = None;
                running = false;
                awaiting_onset = true;
                let _ = super::sync_audible_clock_to_player(gen, last_pos, true, true, true);
                paused_clock_synced = true;
            } else if !paused_clock_synced {
                let _ = super::sync_audible_clock_to_player(gen, last_pos, true, true, true);
                paused_clock_synced = true;
            }
            thread::sleep(Duration::from_millis(10));
            continue;
        }
        paused_clock_synced = false;
        if sink.is_none() {
            reader
                .seek_to(clip_start + last_pos.max(0.0))
                .map_err(WorkerError::from)?;
            seek_base = last_pos.max(0.0);
            eof = false;
            queued_burst = None;
            burst_pos = 0;
            emitted_content_frames = (seek_base * SPEAKER_SAMPLE_RATE as f64).round() as u64;
            total_real_frames = 0;
            running = false;
            awaiting_onset = true;
            sink = Some(match open_dolby_sink(&enumerator, DolbyExclusiveKind::Passthrough, gen, stop) {
                Ok(sink) => sink,
                Err(_) if over(stop, gen) => return Ok(PassEnd::Done),
                Err(error) => return Err(error),
            });
            last_dev_epoch = audio_viz::output_device_epoch();
            last_dev_probe = Instant::now();
            super::set_dolby_status(gen, &super::bitperfect::l10n(
                "杜比直通已启用 · HDMI IEC 61937（E-AC-3 / Dolby Digital Plus）",
                [
                    "杜比直通已啟用 · HDMI IEC 61937（E-AC-3 / Dolby Digital Plus）",
                    "Dolby passthrough active · HDMI IEC 61937 (E-AC-3 / Dolby Digital Plus)",
                    "Dolby パススルー有効 · HDMI IEC 61937（E-AC-3 / Dolby Digital Plus）",
                    "Dolby 패스스루 활성 · HDMI IEC 61937(E-AC-3 / Dolby Digital Plus)",
                ],
            ));
        }

        let epoch_now = audio_viz::output_device_epoch();
        if epoch_now != last_dev_epoch || last_dev_probe.elapsed() >= Duration::from_millis(650) {
            last_dev_epoch = epoch_now;
            last_dev_probe = Instant::now();
            if let Some(ref s) = sink {
                if let Some(want) = super::wanted_output_id(&enumerator, super::chosen_output_id().as_deref()) {
                    if want != s.device_id {
                        last_pos = if running {
                            (seek_base + s.played_sec()).min(if dur > 0.5 { dur } else { f64::MAX })
                        } else {
                            seek_base
                        };
                        let _ = s.client.Stop();
                        sink = None;
                        running = false;
                        continue;
                    }
                }
            }
        }

        let make_next_burst = |reader: &mut crate::dolby_binaural::DolbyPassthroughReader,
                               emitted: &mut u64,
                               eof: &mut bool|
         -> Result<Option<Vec<u8>>, String> {
            if let Some(max) = max_content_frames {
                if *emitted >= max {
                    *eof = true;
                    return Ok(None);
                }
            }
            match reader.next_access_unit()? {
                Some(au) => {
                    *emitted += 1536;
                    build_iec61937_burst(&au).map(Some)
                }
                None => {
                    *eof = true;
                    Ok(None)
                }
            }
        };

        if !running {
            let s = sink.as_ref().unwrap();
            let padding = match s.client.GetCurrentPadding() {
                Ok(p) => p,
                Err(e) => {
                    return Err(device_error(classify_open_error(
                        DolbyExclusiveKind::Passthrough,
                        e.code(),
                        "读取设备缓冲区状态失败",
                    )));
                }
            };
            let free = s.buf_frames.saturating_sub(padding);
            let mut written = 0u32;
            while written < free {
                if queued_burst.is_none() {
                    queued_burst = make_next_burst(&mut reader, &mut emitted_content_frames, &mut eof)
                        .map_err(WorkerError::from)?;
                    burst_pos = 0;
                    if queued_burst.is_none() {
                        break;
                    }
                }
                let burst = queued_burst.as_ref().unwrap();
                let available_frames = ((burst.len() - burst_pos) / 4) as u32;
                let take = available_frames.min(free - written);
                let bytes = &queued_burst.as_ref().unwrap()[burst_pos..burst_pos + take as usize * 4];
                if let Err(hr) = write_sink_frames(s, take, bytes) {
                    return Err(device_error(classify_open_error(
                        DolbyExclusiveKind::Passthrough,
                        hr,
                        "写入直通数据失败",
                    )));
                }
                burst_pos += take as usize * 4;
                written += take;
                if burst_pos >= PASSTHROUGH_BURST_BYTES {
                    queued_burst = None;
                    total_real_frames += PASSTHROUGH_BURST_FRAMES as u64;
                }
            }
            if written < free {
                let pad = free - written;
                let zeros = vec![0u8; pad as usize * 4];
                if let Err(hr) = write_sink_frames(s, pad, &zeros) {
                    return Err(device_error(classify_open_error(
                        DolbyExclusiveKind::Passthrough,
                        hr,
                        "填充直通缓冲区失败",
                    )));
                }
            }
            if eof && queued_burst.is_none() && total_real_frames == 0 {
                break;
            }
            if let Err(e) = s.client.Start() {
                return Err(device_error(classify_open_error(
                    DolbyExclusiveKind::Passthrough,
                    e.code(),
                    "启动直通输出失败",
                )));
            }
            super::note_output_playing(Some(&s.device_id));
            let _ = super::sync_audible_clock_to_player_ex(gen, seek_base, false, true, true, false);
            running = true;
            awaiting_onset = true;
            last_feed = Instant::now();
            continue;
        }

        let _ = WaitForSingleObject(sink.as_ref().unwrap().event.handle, 120);
        if over(stop, gen) {
            break;
        }
        let s = sink.as_ref().unwrap();
        let padding = match s.client.GetCurrentPadding() {
            Ok(p) => p,
            Err(e) => {
                return Err(device_error(classify_open_error(
                    DolbyExclusiveKind::Passthrough,
                    e.code(),
                    "读取设备缓冲区状态失败",
                )));
            }
        };
        let free = s.buf_frames.saturating_sub(padding);
        if free == 0 {
            if last_feed.elapsed() > Duration::from_secs(3) && !super::PENDING_SEEK_ARMED.load(Ordering::Acquire) {
                return Err(device_error(super::bitperfect::msg_device_lost()));
            }
        } else {
            last_feed = Instant::now();
            let mut written = 0u32;
            while written < free {
                if queued_burst.is_none() {
                    queued_burst = make_next_burst(&mut reader, &mut emitted_content_frames, &mut eof)
                        .map_err(WorkerError::from)?;
                    burst_pos = 0;
                    if queued_burst.is_none() {
                        break;
                    }
                }
                let burst_len = queued_burst.as_ref().unwrap().len();
                let available_frames = ((burst_len - burst_pos) / 4) as u32;
                let take = available_frames.min(free - written);
                let bytes = &queued_burst.as_ref().unwrap()[burst_pos..burst_pos + take as usize * 4];
                if let Err(hr) = write_sink_frames(s, take, bytes) {
                    return Err(device_error(classify_open_error(
                        DolbyExclusiveKind::Passthrough,
                        hr,
                        "写入直通数据失败",
                    )));
                }
                burst_pos += take as usize * 4;
                written += take;
                if burst_pos >= PASSTHROUGH_BURST_BYTES {
                    queued_burst = None;
                    total_real_frames += PASSTHROUGH_BURST_FRAMES as u64;
                }
            }
            if written < free && eof {
                let pad = free - written;
                let zeros = vec![0u8; pad as usize * 4];
                let _ = write_sink_frames(s, pad, &zeros);
            }
        }
        let played = s.played_sec();
        last_pos = if dur > 0.5 {
            (seek_base + played).min(dur)
        } else {
            seek_base + played
        };
        if awaiting_onset {
            if played > 0.001 {
                let _ = super::sync_audible_clock_and_settle_seek(
                    gen,
                    last_pos,
                    false,
                    true,
                    true,
                    true,
                    &mut settle_seq,
                );
                awaiting_onset = false;
                last_sync = Instant::now();
            }
        } else if last_sync.elapsed() >= Duration::from_millis(45) {
            let _ = super::sync_audible_clock_and_settle_seek(
                gen,
                last_pos,
                false,
                false,
                false,
                true,
                &mut settle_seq,
            );
            last_sync = Instant::now();
        }
        if eof && queued_burst.is_none() {
            let played_frames = s.played_frames();
            if played_frames >= total_real_frames {
                let _ = s.client.Stop();
                super::dispatch_natural_eof(gen, stop);
                return Ok(PassEnd::Done);
            }
        }
    }
    if let Some(ref s) = sink {
        let _ = s.client.Stop();
    }
    Ok(PassEnd::Done)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extensible_iec61937_struct_has_documented_size_and_layout() {
        let wfx = passthrough_wave_format(false, 8);
        assert_eq!(std::mem::size_of::<WAVEFORMATEXTENSIBLE>(), 40);
        assert_eq!(std::mem::size_of::<WfxIec61937>(), 52);
        let raw = &wfx as *const WfxIec61937 as *const u8;
        let u16_at = |offset: usize| unsafe { u16::from_le_bytes([*raw.add(offset), *raw.add(offset + 1)]) };
        let u32_at = |offset: usize| unsafe {
            u32::from_le_bytes([
                *raw.add(offset),
                *raw.add(offset + 1),
                *raw.add(offset + 2),
                *raw.add(offset + 3),
            ])
        };
        assert_eq!(u16_at(0), 0xFFFE);
        assert_eq!(u16_at(2), 2);
        assert_eq!(u32_at(4), 192_000);
        assert_eq!(u16_at(14), 16);
        assert_eq!(u16_at(16), 34);
        assert_eq!(u32_at(20), 0x3F);
        assert_eq!(u32_at(40), 48_000);
        assert_eq!(u32_at(44), 8);
    }

    #[test]
    fn speaker_layout_conversion_folds_heights_for_7_1_device() {
        let fmt = DeviceFormat {
            container_bytes: 4,
            valid_bits: 32,
            is_float: true,
        };
        let mut frame = [0.0f32; SPEAKER_CHANNELS];
        frame[0] = 0.4;
        frame[8] = 0.2;
        frame[9] = 0.1;
        let mut out = Vec::new();
        fill_speaker_bytes(&frame, 8, fmt, 1.0, &mut out);
        assert_eq!(out.len(), 8 * 4);
        let sample = |index: usize| f32::from_le_bytes(out[index * 4..index * 4 + 4].try_into().unwrap());
        assert!((sample(0) - (0.4 + 0.2 * std::f32::consts::FRAC_1_SQRT_2)).abs() < 1.0e-5);
        assert!((sample(1) - 0.1 * std::f32::consts::FRAC_1_SQRT_2).abs() < 1.0e-5);
        fill_speaker_bytes(&frame, 12, fmt, 0.5, &mut out);
        assert_eq!(out.len(), 12 * 4);
        let first = f32::from_le_bytes(out[0..4].try_into().unwrap());
        assert!((first - 0.2).abs() < 1.0e-6);
    }

    #[test]
    fn iec61937_burst_header_length_and_byte_swap() {
        let au = vec![0x0Bu8, 0x77, 0x12, 0x34, 0x56];
        let burst = build_iec61937_burst(&au).expect("burst");
        assert_eq!(burst.len(), PASSTHROUGH_BURST_BYTES);
        assert_eq!(&burst[0..2], &[0x72, 0xF8]);
        assert_eq!(&burst[2..4], &[0x1F, 0x4E]);
        assert_eq!(&burst[4..6], &[0x15, 0x00]);
        // Pd is payload bytes for E-AC-3.
        assert_eq!(&burst[6..8], &[4, 0]);
        // Pairs are byte-swapped (0x0B77 sample -> bytes 77 0B).
        assert_eq!(&burst[8..12], &[0x77, 0x0B, 0x34, 0x12]);
    }
}
