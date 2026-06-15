from fastapi import APIRouter, UploadFile, File, HTTPException
import numpy as np
import io, wave

router = APIRouter()

def analyze_audio_features(audio_bytes: bytes) -> dict:
    try:
        with wave.open(io.BytesIO(audio_bytes)) as wav_file:
            n_channels = wav_file.getnchannels()
            sample_rate = wav_file.getframerate()
            n_frames = wav_file.getnframes()
            raw_data = wav_file.readframes(n_frames)

        samples = np.frombuffer(raw_data, dtype=np.int16).astype(np.float32) if wav_file.getsampwidth() == 2 \
            else np.frombuffer(raw_data, dtype=np.uint8).astype(np.float32) - 128
        samples = samples / (np.max(np.abs(samples)) + 1e-8)
        duration = n_frames / sample_rate

        zero_crossings = np.sum(np.diff(np.sign(samples)) != 0)
        zcr = zero_crossings / len(samples)

        frame_size = int(sample_rate * 0.025)
        frames = [samples[i:i+frame_size] for i in range(0, len(samples)-frame_size, frame_size)]
        frame_energies = [np.mean(f**2) for f in frames if len(f) == frame_size]
        energy_variance = float(np.var(frame_energies)) if frame_energies else 0

        silence_ratio = float(np.sum(np.abs(samples) < 0.01) / len(samples))

        fft = np.fft.rfft(samples[:min(len(samples), sample_rate)])
        magnitude = np.abs(fft)
        spectral_flatness = float(np.exp(np.mean(np.log(magnitude + 1e-8))) / (np.mean(magnitude) + 1e-8))

        indicators = []
        risk_score = 0
        if energy_variance < 0.001: risk_score += 25; indicators.append("Unusually consistent audio energy (TTS indicator)")
        if silence_ratio > 0.4: risk_score += 15; indicators.append("Abnormal silence pattern")
        if spectral_flatness > 0.8: risk_score += 30; indicators.append("Flat spectral profile (synthetic voice indicator)")
        if zcr < 0.02 or zcr > 0.25: risk_score += 20; indicators.append("Irregular zero-crossing rate")
        if duration < 1.0: risk_score += 10; indicators.append("Very short audio clip")

        risk_score = min(risk_score, 100)
        verdict = "LIKELY AI-GENERATED" if risk_score >= 60 else "SUSPICIOUS" if risk_score >= 35 else "LIKELY AUTHENTIC"

        return {
            "verdict": verdict, "risk_score": risk_score, "indicators": indicators,
            "audio_stats": {
                "duration_seconds": round(duration, 2),
                "sample_rate": sample_rate,
                "channels": n_channels,
                "energy_variance": round(energy_variance, 6),
                "silence_ratio": round(silence_ratio, 3),
                "spectral_flatness": round(spectral_flatness, 3),
                "zero_crossing_rate": round(zcr, 4)
            },
            "note": "Analysis based on spectral and statistical features. For production use, integrate Wav2Vec2 deepfake classifier."
        }
    except Exception as e:
        return {"verdict": "ANALYSIS_FAILED", "risk_score": 0, "indicators": [], "error": str(e),
                "note": "Please upload a valid WAV file."}

@router.post("/detect")
async def detect_deepfake(file: UploadFile = File(...)):
    if not file.filename:
        raise HTTPException(status_code=400, detail="No file provided")
    audio_bytes = await file.read()
    if len(audio_bytes) > 10 * 1024 * 1024:
        raise HTTPException(status_code=400, detail="File too large. Maximum 10MB.")
    result = analyze_audio_features(audio_bytes)
    result["filename"] = file.filename
    result["file_size_kb"] = round(len(audio_bytes) / 1024, 1)
    return result
