# FFmpeg: Dolby Vision RPU, arnndn and XPSNR vulnerabilities (July 2026)

This folder documents six FFmpeg vulnerabilities that I reported to the FFmpeg
security team on July 7, 2026, together with a seventh report that FFmpeg
concluded is not a vulnerability. All six are fixed upstream.

- **Vendor / product:** FFmpeg (`libavcodec`, `libavfilter`)
- **Affected:** FFmpeg before 8.1.3, and 9.0 before 9.0.1 (each bug's first
  affected version is listed below)
- **Fixed in:** FFmpeg 8.1.3 (Sep 20, 2026), 9.0.1 (Aug 12, 2026), 9.1 and later
- **Fix PRs:** [#23908](https://code.ffmpeg.org/FFmpeg/FFmpeg/pulls/23908),
  [#23909](https://code.ffmpeg.org/FFmpeg/FFmpeg/pulls/23909),
  [#23911](https://code.ffmpeg.org/FFmpeg/FFmpeg/pulls/23911),
  [#23913](https://code.ffmpeg.org/FFmpeg/FFmpeg/pulls/23913)
- **CVE status:** CVE IDs requested from MITRE, pending. FFmpeg agreed to CVEs
  being requested for the real security issues (email, Oct 13, 2026).
- **Public write-up:** [Six Patched FFmpeg Bugs: Dolby Vision, arnndn and XPSNR](https://kenanalghythee.com/blog/ffmpeg-dovi-arnndn-xpsnr/)

The bugs were found with our static analyzer, reviewed manually, and reproduced
under AddressSanitizer / UndefinedBehaviorSanitizer. Crash reports for every bug
are in [AsanCrashesReports](./AsanCrashesReports).

## Summary

| # | Vulnerability | Component | Type | CVSS 4.0 | CVSS 3.1 | Fix commit (master) |
|---|---|---|---|---|---|---|
| 1 | EMDF footer heap over-read | `libavcodec/dovi_rpudec.c`, `cbs_av1_syntax_template.c` | Heap OOB read (CWE-125) | 5.3 Medium | 4.3 Medium | [`e2bc6d88cd`](https://git.ffmpeg.org/gitweb/ffmpeg.git/commit/e2bc6d88cd68184288c16570e04881c3a426a05a) |
| 2 | Missing RPU accepted as valid | `libavcodec/bsf/dovi_rpu.c` | Invalid pointer read (CWE-476) | 7.1 High | 6.5 Medium | [`534f16d866`](https://git.ffmpeg.org/gitweb/ffmpeg.git/commit/534f16d866c732a85c34ac576d66d578669578f1) |
| 3 | Unbounded type-2 RPU fields | `libavcodec/dovi_rpudec.c`, `dovi_rpuenc.c` | Global OOB read, integer overflow (CWE-125, CWE-190) | 7.1 High | 6.5 Medium | [`79e10e5196`](https://git.ffmpeg.org/gitweb/ffmpeg.git/commit/79e10e51960f848b82c597c540087bcc66aa6e17), [`f1ed338541`](https://git.ffmpeg.org/gitweb/ffmpeg.git/commit/f1ed338541d7596f5cd7721288049745ec5265f5) |
| 4 | Unchecked `vdr_rpu_id` | `libavcodec/dovi_rpuenc.c` | Heap OOB write (CWE-787) | 7.7 High | 7.5 High | [`372a611913`](https://git.ffmpeg.org/gitweb/ffmpeg.git/commit/372a611913e6e2ba3d0fe859a00934f974f7d003) |
| 5 | DCT reads past its input | `libavfilter/af_arnndn.c` | Stack OOB read (CWE-125) | 5.3 Medium | 4.3 Medium | [`e38b5d15bd`](https://git.ffmpeg.org/gitweb/ffmpeg.git/commit/e38b5d15bd93585f96c75e31e2dd1e1fe9294d05) |
| 6 | Zero block size on small frames | `libavfilter/vf_xpsnr.c` | Divide by zero (CWE-369) | 7.1 High | 6.5 Medium | [`06fd4fd0e7`](https://git.ffmpeg.org/gitweb/ffmpeg.git/commit/06fd4fd0e787e819fd697dc687efe7f7eae798c8) |

CVSS 4.0 and 3.1 scores are our own assessment; no CNA has scored these bugs
yet. Following CVSS guidance for libraries, they assume the reasonable worst-case
deployment: a service processing media received over the network (network
attack vector, no privileges, user interaction required).

## Included vulnerabilities

1. **Dolby Vision RPU: EMDF footer heap out-of-bounds read**
   - Component: `libavcodec/dovi_rpudec.c` (`ff_dovi_rpu_parse`), reached through
     the AV1 path of the `dovi_rpu` bitstream filter (`libavcodec/bsf/dovi_rpu.c`,
     `dovi_rpu_update_fragment_av1`)
   - Summary: the EMDF footer check covers the payload size but not the 17 footer
     bits read next. A crafted, slightly-too-short AV1 Dolby Vision payload makes
     the bit reader read past the end of the ITU-T T.35 payload buffer, which
     `cbs_av1_read_metadata_itut_t35()` allocated without padding. Triggered by a
     crafted MP4 processed with `-bsf:v dovi_rpu`.
   - Introduced: `f131086a7092d902286c5f58fbb04be9dfb44fe0` (Apr 12, 2024), first in FFmpeg 7.1
   - Fix: [PR #23909](https://code.ffmpeg.org/FFmpeg/FFmpeg/pulls/23909), master commit
     [`e2bc6d88cd68184288c16570e04881c3a426a05a`](https://git.ffmpeg.org/gitweb/ffmpeg.git/commit/e2bc6d88cd68184288c16570e04881c3a426a05a)
     "avcodec/cbs_av1: pad the ITU-T T.35 payload buffer"
   - Fix location: `libavcodec/cbs_av1_syntax_template.c`, `metadata_itut_t35()`: the
     payload buffer is allocated with `AV_INPUT_BUFFER_PADDING_SIZE` extra zeroed bytes
   - Attack complexity: Low. One `ffmpeg` command on a crafted file reaches it: `ffmpeg -i crafted.mp4 -map 0:v:0 -c copy -bsf:v dovi_rpu -f null -`. It crashes reliably under ASan; in a normal build the few-byte over-read usually reads neighboring heap memory without crashing, so availability impact is rated Low.
   - CVSS 4.0: 5.3 Medium (`CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:N/VI:N/VA:L/SC:N/SI:N/SA:N`)
   - CVSS 3.1: 4.3 Medium (`AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:L`)
   - Crashes: [bug1_dovi_emdf_footer](./AsanCrashesReports/bug1_dovi_emdf_footer)

2. **Dolby Vision `dovi_rpu` bitstream filter: "no RPU" treated as valid**
   - Component: `libavcodec/bsf/dovi_rpu.c` (`update_rpu`, `dovi_rpu_update_fragment_av1`)
   - Summary: `update_rpu()` can return success with a `NULL` RPU and size 0. The
     AV1 caller did not check for this and set the T.35 payload to `rpu + 1` with
     size `rpu_size - 1` (address `0x1`, underflowed size).
     `cbs_av1_write_metadata_itut_t35()` then reads from that address and crashes.
   - Introduced: `b3d33f11fa42487ccc5acda9077dfd5a8d4af9a4` (Jun 14, 2024, when the filter was added), first in FFmpeg 7.1
   - Fix: [PR #23911](https://code.ffmpeg.org/FFmpeg/FFmpeg/pulls/23911), master commit
     [`534f16d866c732a85c34ac576d66d578669578f1`](https://git.ffmpeg.org/gitweb/ffmpeg.git/commit/534f16d866c732a85c34ac576d66d578669578f1)
     "avcodec/bsf/dovi_rpu: handle update_rpu() returning no RPU"
   - Fix location: `libavcodec/bsf/dovi_rpu.c`, `dovi_rpu_update_fragment_hevc()` and
     `dovi_rpu_update_fragment_av1()` now handle the no-RPU case
   - Attack complexity: Low. The same one-command `ffmpeg` path as bug 1 (`-bsf:v dovi_rpu` on a crafted AV1 file). It dereferences address `0x1`, so it crashes every build.
   - CVSS 4.0: 7.1 High (`CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N`)
   - CVSS 3.1: 6.5 Medium (`AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:H`)
   - Crashes: [bug2_dovi_no_rpu](./AsanCrashesReports/bug2_dovi_no_rpu)

3. **Dolby Vision type-2 RPU: unbounded fields reach the RPU generator**
   - Component: `libavcodec/dovi_rpudec.c` (`ff_dovi_rpu_parse`) and
     `libavcodec/dovi_rpuenc.c` (`ff_dovi_rpu_generate`, `set_ue_golomb`)
   - Summary: `num_x_partitions` / `num_y_partitions` were read as
     `get_ue_golomb_long(gb) + 1` with no upper bound, and very large polynomial
     coefficients were accepted. When the RPU is regenerated, these values reach
     `set_ue_golomb()`, which indexes a small lookup table with them: an ASan
     global-buffer-overflow read, plus UBSan signed integer overflow.
   - Introduced: `f131086a7092d902286c5f58fbb04be9dfb44fe0` (Apr 12, 2024), first in FFmpeg 7.1
   - Fix: [PR #23911](https://code.ffmpeg.org/FFmpeg/FFmpeg/pulls/23911), master commits
     [`79e10e51960f848b82c597c540087bcc66aa6e17`](https://git.ffmpeg.org/gitweb/ffmpeg.git/commit/79e10e51960f848b82c597c540087bcc66aa6e17)
     "avcodec/dovi_rpudec: bound num_x/y_partitions" and
     [`f1ed338541d7596f5cd7721288049745ec5265f5`](https://git.ffmpeg.org/gitweb/ffmpeg.git/commit/f1ed338541d7596f5cd7721288049745ec5265f5)
     "avcodec/dovi_rpuenc: validate the data mapping before generation"
   - Fix location: `libavcodec/dovi_rpudec.c` rejects partition counts outside
     1–65535; `libavcodec/dovi_rpuenc.c` validates partitions, pivots, polynomial and
     MMR orders and coefficient ranges before generation
   - Attack complexity: Low. The same one-command `ffmpeg` path (`-bsf:v dovi_rpu` on a crafted file carrying a type-2 RPU).
   - CVSS 4.0: 7.1 High (`CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N`)
   - CVSS 3.1: 6.5 Medium (`AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:H`)
   - Crashes: [bug3_dovi_type2_fields](./AsanCrashesReports/bug3_dovi_type2_fields)

4. **Dolby Vision RPU generator: heap out-of-bounds write through `vdr_rpu_id`**
   - Component: `libavcodec/dovi_rpuenc.c` (`ff_dovi_rpu_generate`)
   - Summary: `vdr_rpu_id` from the caller's `AVDOVIMetadata` indexes the
     fixed-size `s->vdr[]` table without a range check. An out-of-range ID treats
     adjacent memory as a mapping pointer, leading to a 5,144-byte heap write
     (`memcpy`), an invalid free, or a stack out-of-bounds read depending on memory
     layout. Reached through the public API by applications that pass Dolby Vision
     metadata to the encoder.
   - Introduced: `fd00a56653cd643859197cbdfeb9443828033421` (Jul 18, 2024), first in FFmpeg 7.1
   - Fix: [PR #23911](https://code.ffmpeg.org/FFmpeg/FFmpeg/pulls/23911), master commit
     [`372a611913e6e2ba3d0fe859a00934f974f7d003`](https://git.ffmpeg.org/gitweb/ffmpeg.git/commit/372a611913e6e2ba3d0fe859a00934f974f7d003)
     "avcodec/dovi_rpuenc: validate vdr_rpu_id from the input metadata"
   - Fix location: `libavcodec/dovi_rpuenc.c`, `ff_dovi_rpu_generate()` rejects IDs
     above `DOVI_MAX_DM_ID` with `AVERROR_INVALIDDATA`
   - Attack complexity: High (CVSS 3.1 `AC:H`, CVSS 4.0 `AT:P`). Not reachable from the `ffmpeg` command line in our testing; it needs an application that passes attacker-influenced Dolby Vision metadata to the encoder through the libavcodec API.
   - CVSS 4.0: 7.7 High (`CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:P/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N`)
   - CVSS 3.1: 7.5 High (`AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:H`)
   - Crashes: [bug4_dovi_vdr_rpu_id](./AsanCrashesReports/bug4_dovi_vdr_rpu_id)

5. **arnndn: DCT stack out-of-bounds read**
   - Component: `libavfilter/af_arnndn.c` (`dct`, `compute_frame_features`, `rnnoise_channel`)
   - Summary: `dct()` calls `scalarproduct_float(in, dct_table[i], FFALIGN(NB_BANDS, 4))`,
     reading 24 floats, but the `Ly` and `Exp` stack arrays hold `NB_BANDS` (22).
     Every call reads two floats past a stack array. Reachable with `-af arnndn`.
   - Introduced: `ace1cc616308ef8f4aedc7814778b08eca2fd92b` (Aug 27, 2020), first in FFmpeg 4.4
   - Fix: [PR #23913](https://code.ffmpeg.org/FFmpeg/FFmpeg/pulls/23913), master commit
     [`e38b5d15bd93585f96c75e31e2dd1e1fe9294d05`](https://git.ffmpeg.org/gitweb/ffmpeg.git/commit/e38b5d15bd93585f96c75e31e2dd1e1fe9294d05)
     "avfilter/af_arnndn: pad the DCT input buffers to the read length"
   - Fix location: `libavfilter/af_arnndn.c`, `Ly` and `Exp` enlarged to
     `FFALIGN(NB_BANDS, 4)` entries with the extra entries zeroed
   - Attack complexity: Low. One `ffmpeg` command with the filter on any audio input, e.g. `ffmpeg -i input.wav -af arnndn=m=model.rnnn -f null -`. No crafted input is needed, but the attacker also can't control the over-read.
   - CVSS 4.0: 5.3 Medium (`CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:N/VI:N/VA:L/SC:N/SI:N/SA:N`)
   - CVSS 3.1: 4.3 Medium (`AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:L`)
   - Crashes: [bug5_arnndn](./AsanCrashesReports/bug5_arnndn)

6. **XPSNR: divide by zero on small frames**
   - Component: `libavfilter/vf_xpsnr.c` (`get_wsse`, `do_xpsnr`)
   - Summary: the block size `b = 4 * (int)(32 * sqrt(w*h / (3840*2160)) + 0.5)`
     rounds to 0 for frames under about 2,025 pixels (about 45x45), and the
     following lines divide by it (`SIGFPE`, also in non-sanitizer builds).
   - Reproducer:
     ```sh
     ffmpeg -f lavfi -i color=c=black:s=44x44:r=1:d=1 \
            -f lavfi -i color=c=black:s=44x44:r=1:d=1 \
            -lavfi xpsnr -frames:v 1 -f null -
     ```
   - Introduced: `865cd3c0560a965fe096524ed2d8d2962057e6ac` (Aug 28, 2024, when the filter was added), first in FFmpeg 7.1
   - Fix: [PR #23908](https://code.ffmpeg.org/FFmpeg/FFmpeg/pulls/23908), master commit
     [`06fd4fd0e787e819fd697dc687efe7f7eae798c8`](https://git.ffmpeg.org/gitweb/ffmpeg.git/commit/06fd4fd0e787e819fd697dc687efe7f7eae798c8)
     "avfilter/vf_xpsnr: avoid a zero block size on small frames"
   - Fix location: `libavfilter/vf_xpsnr.c`, block size clamped with `FFMAX(1, ...)`
     in `get_wsse()` and `do_xpsnr()`
   - Attack complexity: Low. One `ffmpeg` command with no input file at all (the reproducer above). Integer division by zero crashes every build with `SIGFPE`.
   - CVSS 4.0: 7.1 High (`CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N`)
   - CVSS 3.1: 6.5 Medium (`AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:H`)
   - Crashes: [bug6_xpsnr](./AsanCrashesReports/bug6_xpsnr)

For all crashes, see [Full crashes](./AsanCrashesReports/Asan_Full_crashes_ffmpeg_bugs.txt).

## Reported, not a vulnerability

- **MPEG-TS muxer: short H.264/HEVC packet read** (`libavformat/mpegtsenc.c`,
  `check_h26x_startcode`). The warning path logs the first four bytes of a packet
  even when it is shorter than four bytes. FFmpeg concluded this is not a
  vulnerability because `AVPacket` buffers are always padded, so the read stays
  inside the allocation. No CVE is requested. Logs kept for reference in
  [not_a_vulnerability_mpegts](./AsanCrashesReports/not_a_vulnerability_mpegts).

## Backports

| Fix | Master | release/9.0 (in 9.0.1) | release/8.1 (in 8.1.3) |
|---|---|---|---|
| Bug 1 | `e2bc6d88cd` | `8553e6ef57` | `431807ae93` |
| Bug 2 | `534f16d866` | `9466148a32` | `229845170a` |
| Bug 3 | `79e10e5196`, `f1ed338541` | `ad25ca73b5`, `5d82a3c369` | `1f46ec7612`, `dc2ab3e742` |
| Bug 4 | `372a611913` | `820b0a2182` | `db033ac06a` |
| Bug 5 | `e38b5d15bd` | `3b962c40dd` | `0d9eee3680` |
| Bug 6 | `06fd4fd0e7` | `3257728c61` | `536736a60d` |

## Timeline

- **2026-07-07**: Report sent to the FFmpeg security team (crash logs, patches, write-up).
- **2026-07-25**: FFmpeg opens fix PRs #23908, #23909, #23911 and #23913.
- **2026-07-29**: Standalone reproducers sent for the remaining bugs.
- **2026-07-28 to 2026-07-31**: All four PRs merged into master.
- **2026-08-12**: FFmpeg 9.0.1 released with all six fixes (8.1.3 on 2026-09-20, 9.1 on 2026-11-19).
- **2026-10-13**: FFmpeg confirms all reproducers run clean on master and agrees
  to CVE requests for the real security issues.
- **2026-11-23**: Public disclosure ([write-up](https://kenanalghythee.com/blog/ffmpeg-dovi-arnndn-xpsnr/)).
- **Pending**: CVE IDs from MITRE.

## Disclosure / MITRE submitter

- Original reporter / found by: **Kenan Alghythee**
- All seven upstream fix commits credit the reporter with `Found-by: Kenan Alghythee`.
- Patches submitted by the reporter and merged as authored by Kenan Alghythee
  (5 of 7 fix commits): `e2bc6d88cd` (bug 1), `534f16d866` (bug 2), `f1ed338541`
  (bug 3, encoder), `372a611913` (bug 4), `06fd4fd0e7` (bug 6).
- Fix commits authored by FFmpeg (Michael Niedermayer): `79e10e5196` (bug 3,
  decoder) and `e38b5d15bd` (bug 5).

## Credits

**Kenan Alghythee**¹, **Xiaoguang Wang**¹, **Farhan Saif**¹, **Zechun Cao**²,
**Nico Gibson**², **Hang Zhang**³

¹ SySec Research Group, University of Illinois Chicago\
² Texas A&M University–San Antonio\
³ Indiana University Bloomington

Thanks to Michael Niedermayer and the FFmpeg developers for the fixes and backports.
