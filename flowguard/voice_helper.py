"""Совместимый алиас-шим: flowguard.voice_helper -> flowguard.packet_engine.

Использует тот же паттерн, что и Floweryguard/__init__.py, чтобы все
существующие импорты и mock.patch("flowguard.voice_helper.*") работали
напрямую с каноническим объектом модуля flowguard.packet_engine.
"""

import sys
from flowguard import packet_engine as _packet_engine

sys.modules[__name__] = _packet_engine
