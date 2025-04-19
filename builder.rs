use std::collections::HashMap;

pub struct Builder {
    params: HashMap<String, String>,
}

impl Builder {
    pub fn new() -> Self {
        Builder {
            params: HashMap::new(),
        }
    }

    pub fn set_param(mut self, key: &str, value: &str) -> Self {
        self.params.insert(key.to_string(), value.to_string());
        self
    }

    pub fn with_resolver(mut self) -> Self {
        // Configure the cryptographic resolver here
        // Example: self.params.insert("resolver", "rustls");
        // Configure rustls resolver here
        self.params.insert("resolver", "default");
        self
    }

    pub fn build(self) -> HashMap<String, String> {
        self.params
        
    }
}
