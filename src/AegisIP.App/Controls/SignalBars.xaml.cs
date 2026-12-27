using System.Windows.Controls;
using System.Windows;

namespace AegisIP.App.Controls;

public partial class SignalBars : UserControl
{
    public static readonly DependencyProperty PortWeightProperty =
        DependencyProperty.Register(nameof(PortWeight), typeof(double), typeof(SignalBars), new PropertyMetadata(0d));
    public static readonly DependencyProperty FrequencyWeightProperty =
        DependencyProperty.Register(nameof(FrequencyWeight), typeof(double), typeof(SignalBars), new PropertyMetadata(0d));
    public static readonly DependencyProperty EwmaWeightProperty =
        DependencyProperty.Register(nameof(EwmaWeight), typeof(double), typeof(SignalBars), new PropertyMetadata(0d));

    public SignalBars()
    {
        InitializeComponent();
    }

    public double PortWeight
    {
        get => (double)GetValue(PortWeightProperty);
        set => SetValue(PortWeightProperty, value);
    }

    public double FrequencyWeight
    {
        get => (double)GetValue(FrequencyWeightProperty);
        set => SetValue(FrequencyWeightProperty, value);
    }

    public double EwmaWeight
    {
        get => (double)GetValue(EwmaWeightProperty);
        set => SetValue(EwmaWeightProperty, value);
    }
}
