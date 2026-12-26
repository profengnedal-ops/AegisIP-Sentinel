namespace AegisIP.Core.Detection;

public sealed class EwmaDetector
{
    private readonly double _alpha;
    private readonly int _warmupSamples;
    private readonly double _maxZScore;
    private bool _initialized;
    private int _sampleCount;
    private double _mean;
    private double _variance;

    public EwmaDetector(double alpha = 0.25, int warmupSamples = 60, double maxZScore = 6.0)
    {
        if (alpha <= 0.0 || alpha > 1.0)
            throw new ArgumentOutOfRangeException(nameof(alpha), "Alpha must be in (0, 1].");
        if (warmupSamples < 1)
            throw new ArgumentOutOfRangeException(nameof(warmupSamples), "Warm-up must be >= 1.");
        if (maxZScore <= 0.0)
            throw new ArgumentOutOfRangeException(nameof(maxZScore), "Max Z-score must be > 0.");

        _alpha = alpha;
        _warmupSamples = warmupSamples;
        _maxZScore = maxZScore;
    }

    public bool IsWarmedUp => _sampleCount >= _warmupSamples;
    public int SampleCount => _sampleCount;
    public double Mean => _mean;
    public double StdDev => Math.Sqrt(Math.Max(_variance, 0.0));

    public (double NormalizedScore, double ClampedZScore, bool WarmedUp) Update(double value)
    {
        if (!_initialized)
        {
            _mean = value;
            _variance = 0.0;
            _initialized = true;
            _sampleCount = 1;
            return (0.0, 0.0, IsWarmedUp);
        }

        double diff = value - _mean;
        double prevStdDev = Math.Sqrt(Math.Max(_variance, 1e-9));

        double z = 0.0;
        if (IsWarmedUp && diff > 0.0)
        {
            z = Math.Min(diff / prevStdDev, _maxZScore);
        }

        double incr = _alpha * diff;
        _mean += incr;
        _variance = (1.0 - _alpha) * (_variance + diff * incr);
        _sampleCount++;

        double normalized = IsWarmedUp ? Math.Clamp(z / _maxZScore, 0.0, 1.0) : 0.0;
        return (normalized, z, IsWarmedUp);
    }
}
