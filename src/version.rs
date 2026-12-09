//! Minimal PEP 440 ordering: enough to pick "the release before X" and to order lockfile versions.
//! Handles epochs, release segments, a/b/rc pre-releases, .post and .dev; local versions are ignored.

use std::cmp::Ordering;

#[derive(Debug, Clone)]
pub struct Version {
    epoch: u64,
    release: Vec<u64>,
    /// (phase, n): phase 0=dev-only, 1=a, 2=b, 3=rc, 4=final
    pre: (u8, u64),
    post: Option<u64>,
    dev: Option<u64>,
    pub raw: String,
}

fn num(s: &str) -> u64 {
    s.chars()
        .take_while(|c| c.is_ascii_digit())
        .collect::<String>()
        .parse()
        .unwrap_or(0)
}

fn take<'a>(t: &'a str, p: &str) -> Option<(u64, &'a str)> {
    t.strip_prefix(p)
        .map(|r| (num(r), r.trim_start_matches(|c: char| c.is_ascii_digit())))
}

impl Version {
    pub fn parse(raw: &str) -> Version {
        let s = raw.trim().to_ascii_lowercase();
        let s = s.trim_start_matches('v');
        let s = s.split('+').next().unwrap_or(s);
        let (epoch, rest) = match s.split_once('!') {
            Some((e, r)) => (num(e), r),
            None => (0, s),
        };
        let rel_end = rest
            .find(|c: char| !(c.is_ascii_digit() || c == '.'))
            .unwrap_or(rest.len());
        let release: Vec<u64> = rest[..rel_end]
            .split('.')
            .filter(|p| !p.is_empty())
            .map(num)
            .collect();
        let tail = rest[rel_end..].replace(['-', '_'], ".");
        let mut pre = (4u8, 0u64);
        let mut post = None;
        let mut dev = None;
        let mut t = tail.as_str();
        while !t.is_empty() {
            t = t.trim_start_matches('.');
            if let Some((n, r)) = take(t, "rc")
                .or_else(|| take(t, "preview"))
                .or_else(|| take(t, "pre"))
                .or_else(|| take(t, "c"))
            {
                pre = (3, n);
                t = r;
            } else if let Some((n, r)) = take(t, "alpha").or_else(|| take(t, "a")) {
                pre = (1, n);
                t = r;
            } else if let Some((n, r)) = take(t, "beta").or_else(|| take(t, "b")) {
                pre = (2, n);
                t = r;
            } else if let Some((n, r)) = take(t, "post")
                .or_else(|| take(t, "rev"))
                .or_else(|| take(t, "r"))
            {
                post = Some(n);
                t = r;
            } else if let Some((n, r)) = take(t, "dev") {
                dev = Some(n);
                t = r;
            } else {
                break;
            }
        }
        if dev.is_some() && pre.0 == 4 && post.is_none() {
            pre = (0, 0); // 1.0.dev1 sorts before 1.0a1
        }
        Version {
            epoch,
            release,
            pre,
            post,
            dev,
            raw: raw.to_string(),
        }
    }

    pub fn is_final(&self) -> bool {
        self.pre.0 == 4 && self.dev.is_none()
    }
}

impl Ord for Version {
    fn cmp(&self, o: &Self) -> Ordering {
        let len = self.release.len().max(o.release.len());
        let pad = |v: &Vec<u64>| {
            let mut v = v.clone();
            v.resize(len, 0);
            v
        };
        self.epoch
            .cmp(&o.epoch)
            .then_with(|| pad(&self.release).cmp(&pad(&o.release)))
            .then_with(|| self.pre.cmp(&o.pre))
            .then_with(|| {
                self.post
                    .map_or(-1i128, |p| p as i128)
                    .cmp(&o.post.map_or(-1i128, |p| p as i128))
            })
            .then_with(|| self.dev.unwrap_or(u64::MAX).cmp(&o.dev.unwrap_or(u64::MAX)))
    }
}

impl PartialEq for Version {
    fn eq(&self, o: &Self) -> bool {
        self.cmp(o) == Ordering::Equal
    }
}
impl Eq for Version {}

impl PartialOrd for Version {
    fn partial_cmp(&self, o: &Self) -> Option<Ordering> {
        Some(self.cmp(o))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ordering() {
        let v = |s| Version::parse(s);
        let mut xs = vec![
            "1.0.post1",
            "1.0",
            "1.0rc1",
            "1.0a2",
            "1.0.dev3",
            "1.0b1",
            "0.9.9",
            "1!0.1",
            "1.0.1",
        ];
        xs.sort_by_key(|s| v(s));
        assert_eq!(
            xs,
            vec![
                "0.9.9",
                "1.0.dev3",
                "1.0a2",
                "1.0b1",
                "1.0rc1",
                "1.0",
                "1.0.post1",
                "1.0.1",
                "1!0.1"
            ]
        );
        assert_eq!(v("1.0"), v("1.0.0"));
        assert!(v("2026.10.19") > v("2026.10.18"));
        assert!(v("1.82.10") > v("1.82.9"));
        assert!(!v("2.0rc1").is_final() && v("2.0.post1").is_final());
    }
}
