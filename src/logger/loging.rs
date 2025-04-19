use tracing::{Level, subscriber::set_global_default};
use tracing_subscriber::{EnvFilter, FmtSubscriber};

pub fn init_logging() {
    let subscriber = FmtSubscriber::builder()
        .with_env_filter(
            EnvFilter::from_default_env()
                .add_directive(Level::INFO.into())
                .add_directive("nlxss_vpn=debug".parse().unwrap())
        )
        .with_target(true)
        .with_thread_ids(true)
        .with_file(true)
        .with_line_number(true)
        .pretty()
        .build();

    set_global_default(subscriber).expect("Failed to set tracing subscriber");
}