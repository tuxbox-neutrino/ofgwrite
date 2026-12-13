# ofgwrite

ofgwrite writes the kernel and the root file system of an image to the
flash memory (NAND or eMMC) of a set-top box. It can also replace the
image that is running, and on some boxes with several boot slots it
writes into a chosen slot.

ofgwrite from Betacentauri, based on mtd-utils-native-1.5.1 and busybox 1.24.1.

This fork is maintained by tuxbox-neutrino.
Focus: robust, reproducible, branding-free flash integration for
Tuxbox/Neutrino targets.

Upstream base: https://github.com/oe-alliance/ofgwrite, version line 5.0 (upstream branch `5.0`)

## Usage

`ofgwrite <parameter> <image_directory>`

Options:
- `-k --kernel` flash kernel (default)
- `-r --rootfs` flash rootfs (default)
- `-n --nowrite` detect image and target devices without writing
- `--lang=xx` language of the progress window: `de`, `pl`, `ar` or `fi`;
  English without it
- `--dim` while the GUI or another program still runs, darken the screen
  around the progress window instead of clearing it. On the Zgemma H7 the
  screen is cleared anyway.
- `-h --help` show help

## Safety

Run once with `-n` and verify device detection before any real write.
If detection is wrong, do not flash.

## Building

Building needs Git, GNU make, a C compiler and the OpenSSL headers.
`ofgwrite_bin` is linked statically, so the static libraries of the C
library, of libatomic and of OpenSSL must be installed as well.

The progress window is drawn with LVGL, which this repository carries as
the Git submodule `lib/lvgl` (https://github.com/lvgl/lvgl). Fetch it after
cloning. With `--depth 1` the submodule is a download of about 125 MB;
without it, Git also fetches the whole history of LVGL, about 550 MB in all.

```sh
git clone https://github.com/tuxbox-neutrino/ofgwrite.git
cd ofgwrite
git submodule update --init --depth 1
```

`git submodule status` then shows `lib/lvgl` without a `-` or `+` in front
of the commit. If it shows one, for instance in an older clone after
`git pull`, run the last command again from the repository root. Without
the submodule, `make` stops because `lvgl.h` is missing.

Then, from the repository root:

- `make` builds `ofgwrite_bin`, the program the `ofgwrite` script starts.
  Image builds compile it with the receiver's cross compiler, which the
  Makefile takes from `CC`. Built for a PC, it detects and flashes nothing:
  such calls stop with "You're running ofgwrite on a PC. Aborting...".
- `make fbdemo` builds `ofgwrite_fbdemo`, which draws the progress window in
  one of its states on `/dev/fb0` without flashing, for instance to check a
  translation. Its usage is at the top of `tools/fbdemo.c`.

## Fork Policy

- Keep upstream history and attribution intact.
- Keep runtime output and behavior branding-free.
- Carry technical changes for stability, compatibility, and safety.
- Build layers follow `master` of this fork with `AUTOREV`, so a push to
  `master` reaches the next image build.
