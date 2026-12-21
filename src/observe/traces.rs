//! The OpenTelemetry tracer provider, as Go's observe/traces.go.
use crate::app::config::Config;
use opentelemetry::{KeyValue, trace::TracerProvider};
use opentelemetry_otlp::{ExporterBuildError, SpanExporter, WithExportConfig};
use opentelemetry_sdk::{
    Resource,
    trace::{Sampler, SdkTracer, SdkTracerProvider},
};
use std::time::Duration;

/// A target's own provider: the dev tool runs two targets in one process.
/// Parent-based ratio sampling; batched OTLP/HTTP protobuf export on the
/// SDK's own thread, only when OTEL_EXPORTER_OTLP_ENDPOINT is set. Without
/// it spans still give every request its trace id.
pub fn provider(
    config: &Config,
    target: &'static str,
) -> Result<SdkTracerProvider, ExporterBuildError> {
    let resource = Resource::builder_empty()
        .with_service_name(config.otel_service_name.clone())
        .with_attribute(KeyValue::new("target", target))
        .build();
    let mut builder = SdkTracerProvider::builder()
        .with_resource(resource)
        .with_sampler(Sampler::ParentBased(Box::new(Sampler::TraceIdRatioBased(
            config.trace_sampling_probability,
        ))));
    if let Some(endpoint) = &config.otel_endpoint {
        let url = format!("{}/v1/traces", endpoint.as_str().trim_end_matches('/'));
        builder = builder.with_batch_exporter(
            SpanExporter::builder()
                .with_http()
                .with_endpoint(url)
                .build()?,
        );
    }
    Ok(builder.build())
}

pub fn tracer(provider: &SdkTracerProvider) -> SdkTracer {
    provider.tracer("rust-starter-production/http")
}

/// Flushes what the batch holds within a bound, on a blocking thread: the
/// exporter's HTTP client blocks.
pub async fn shutdown(provider: SdkTracerProvider) {
    let flushed =
        tokio::task::spawn_blocking(move || provider.shutdown_with_timeout(Duration::from_secs(5)))
            .await;
    if !matches!(flushed, Ok(Ok(()))) {
        tracing::warn!("Trace flush failed or timed out");
    }
}
