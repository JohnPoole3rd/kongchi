//! Minimal url stub for the offline verification harness.
#[derive(Debug)]
pub struct ParseError;
pub struct Url {
    scheme: String,
    username: String,
    password: Option<String>,
    host: String,
    path: String,
    query: Option<String>,
}
pub struct Segments<'a>(Box<dyn Iterator<Item = &'a str> + 'a>);
impl<'a> Iterator for Segments<'a> {
    type Item = &'a str;
    fn next(&mut self) -> Option<&'a str> {
        self.0.next()
    }
}
pub struct QueryPairsMut<'a> {
    query: &'a mut String,
}
impl<'a> QueryPairsMut<'a> {
    pub fn clear(&mut self) {
        self.query.clear();
    }
    pub fn append_pair(&mut self, key: &str, value: &str) {
        if !self.query.is_empty() {
            self.query.push('&');
        }
        self.query.push_str(&format!("{key}={value}"));
    }
}
pub struct SegmentsMut<'a> {
    url: &'a mut Url,
}
impl<'a> SegmentsMut<'a> {
    pub fn clear(&mut self) {
        self.url.path = String::new();
    }
    pub fn push(&mut self, segment: &str) {
        if self.url.path.is_empty() {
            self.url.path = format!("/{segment}");
        } else {
            self.url.path =
                format!("{}/{segment}", self.url.path.trim_end_matches('/'));
        }
    }
}
impl Url {
    pub fn parse(input: &str) -> Result<Url, ParseError> {
        let (scheme, rest) = input.split_once("://").ok_or(ParseError)?;
        let (authority_and_path, query) = match rest.split_once('?') {
            Some((authority, query)) => (authority, Some(query.to_string())),
            None => (rest, None),
        };
        let (authority, path) = match authority_and_path.split_once('/') {
            Some((authority, path)) => (authority, format!("/{}", path)),
            None => (authority_and_path, "/".to_string()),
        };
        let (userinfo, host) = match authority.split_once('@') {
            Some((userinfo, host)) => (Some(userinfo), host),
            None => (None, authority),
        };
        let (username, password) = match userinfo {
            Some(userinfo) => match userinfo.split_once(':') {
                Some((username, password)) => {
                    (username.to_string(), Some(password.to_string()))
                }
                None => (userinfo.to_string(), None),
            },
            None => (String::new(), None),
        };
        Ok(Url {
            scheme: scheme.to_string(),
            username,
            password,
            host: host.to_string(),
            path,
            query,
        })
    }
    pub fn username(&self) -> &str {
        &self.username
    }
    pub fn password(&self) -> Option<&str> {
        self.password.as_deref()
    }
    pub fn set_username(&mut self, username: &str) -> Result<(), ()> {
        self.username = username.to_string();
        Ok(())
    }
    pub fn set_password(&mut self, password: Option<&str>) -> Result<(), ()> {
        self.password = password.map(str::to_string);
        Ok(())
    }
    pub fn query_pairs<'a>(
        &'a self,
    ) -> impl Iterator<Item = (std::borrow::Cow<'a, str>, std::borrow::Cow<'a, str>)> + 'a
    {
        self.query
            .as_deref()
            .unwrap_or("")
            .split('&')
            .filter(|pair| !pair.is_empty())
            .map(|pair| match pair.split_once('=') {
                Some((key, value)) => (
                    std::borrow::Cow::Owned(key.to_string()),
                    std::borrow::Cow::Owned(value.to_string()),
                ),
                None => (
                    std::borrow::Cow::Owned(pair.to_string()),
                    std::borrow::Cow::Borrowed(""),
                ),
            })
    }
    pub fn query_pairs_mut(&mut self) -> QueryPairsMut<'_> {
        if self.query.is_none() {
            self.query = Some(String::new());
        }
        QueryPairsMut {
            query: self.query.as_mut().unwrap(),
        }
    }
    pub fn path_segments(&self) -> Option<Segments<'_>> {
        if self.path.is_empty() {
            None
        } else {
            Some(Segments(Box::new(
                self.path.split('/').filter(|segment| !segment.is_empty()),
            )))
        }
    }
    pub fn path_segments_mut(&mut self) -> Result<SegmentsMut<'_>, ()> {
        Ok(SegmentsMut { url: self })
    }
}
impl std::fmt::Display for Url {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}://", self.scheme)?;
        if !self.username.is_empty() || self.password.is_some() {
            write!(f, "{}", self.username)?;
            if let Some(password) = &self.password {
                write!(f, ":{password}")?;
            }
            write!(f, "@")?;
        }
        write!(f, "{}{}", self.host, self.path)?;
        if let Some(query) = &self.query {
            if !query.is_empty() {
                write!(f, "?{query}")?;
            }
        }
        Ok(())
    }
}