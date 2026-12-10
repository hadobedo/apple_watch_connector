"""Build only the pinned proof emulator and JNI adapter; no Apple binary is bundled."""
import argparse
import os
from pathlib import Path
import shutil
import subprocess
import sys

parser = argparse.ArgumentParser()
parser.add_argument('--ndk', type=Path, required=True)
parser.add_argument('--cargo', required=True)
parser.add_argument('--output', type=Path, required=True)
args = parser.parse_args()
root = Path(__file__).resolve().parent
host = 'darwin-x86_64' if sys.platform == 'darwin' else 'linux-x86_64'
toolchain = args.ndk / 'toolchains/llvm/prebuilt' / host
compiler = toolchain / 'bin/aarch64-linux-android33-clang'
if not compiler.is_file():
    raise SystemExit('Android proof compiler unavailable')
stub = root / 'target/android-thread-link'
stub.mkdir(parents=True, exist_ok=True)
(stub / 'empty.c').write_text('/* Bionic provides pthread functions in libc. */\n')
subprocess.run([compiler, '-c', stub / 'empty.c', '-o', stub / 'empty.o'], check=True)
subprocess.run([toolchain / 'bin/llvm-ar', 'rc', stub / 'libpthread.a', stub / 'empty.o'], check=True)
env = os.environ.copy()
for name in ['ANDROID_NDK', 'ANDROID_NDK_HOME', 'ANDROID_NDK_ROOT']:
    env[name] = str(args.ndk)
env['CC_aarch64_linux_android'] = str(compiler)
env['CXX_aarch64_linux_android'] = str(compiler) + '++'
env['AR_aarch64_linux_android'] = str(toolchain / 'bin/llvm-ar')
env['CFLAGS_aarch64_linux_android'] = '-L' + str(stub)
env['CXXFLAGS_aarch64_linux_android'] = '-L' + str(stub)
env['CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER'] = str(compiler)
builtins = next((toolchain / 'lib/clang').glob('*/lib/linux/libclang_rt.builtins-aarch64-android.a'))
env['CARGO_TARGET_AARCH64_LINUX_ANDROID_RUSTFLAGS'] = f'-L native={stub} -C link-arg={builtins} -C link-arg=-Wl,-z,max-page-size=16384'
env['BINDGEN_EXTRA_CLANG_ARGS_aarch64_linux_android'] = '--sysroot=' + str(toolchain / 'sysroot')
subprocess.run([args.cargo, 'build', '--locked', '--release', '--target', 'aarch64-linux-android', '--features', 'jni', '--lib'], cwd=root, env=env, check=True)
args.output.parent.mkdir(parents=True, exist_ok=True)
shutil.copy2(root / 'target/aarch64-linux-android/release/libadi_core.so', args.output)
