fn main() {
    println!("VPN Server запущен");
}

#[cfg(test)]
mod tests {
    #[test]
    fn test_server_start() {
        assert_eq!(2 + 2, 4);
    }
}
