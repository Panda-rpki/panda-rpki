impl<'a> Rpkiv1PublicationPointRunner<'a> {
    pub(crate) fn record_publication_point_total_ms(&self, manifest_rsync_uri: &str, ms: u64) {
        if let Some(timing) = self.timing.as_ref() {
            timing.record_publication_point_nanos(manifest_rsync_uri, ms.saturating_mul(1_000_000));
        }
    }

    pub(crate) fn record_publication_point_step_ms(
        &self,
        manifest_rsync_uri: &str,
        step: &'static str,
        ms: u64,
    ) {
        if let Some(timing) = self.timing.as_ref() {
            timing.record_publication_point_step_nanos(
                manifest_rsync_uri,
                step,
                ms.saturating_mul(1_000_000),
            );
        }
    }
}
