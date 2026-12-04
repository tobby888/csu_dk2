"""CAS 图形验证码识别助手（可选）：stdin 读图片字节，stdout 输出识别文本。

Go 服务端没有内置 OCR 模型，配置 CSU_DK_OCR_CMD 指向本脚本即可沿用原 Python 版的 ddddocr：

    pip install ddddocr
    CSU_DK_OCR_CMD="python3 tools/ocr_helper.py"

识别失败时输出空行、退出码 1；服务端据此走人工路径，不会拿空字符串去提交登录。
"""
from __future__ import annotations

import sys


def main() -> int:
    image = sys.stdin.buffer.read()
    if not image:
        return 1
    try:
        import ddddocr

        engine = ddddocr.DdddOcr(show_ad=False)
        text = engine.classification(image)
    except Exception as error:  # noqa: BLE001 - 任何故障都按"没识别出来"处理
        print(f"[ocr] {error}", file=sys.stderr)
        return 1
    sys.stdout.write(str(text or "").strip() + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
