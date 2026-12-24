use serde::{Deserialize, Serialize};

use crate::error::ApiError;

#[derive(Debug, Serialize)]
pub struct Page<T> {
    pub items: Vec<T>,
    pub page: u32,
    pub per_page: u32,
    pub total: i64,
}

#[derive(Debug, Deserialize)]
pub struct PaginationQuery {
    #[serde(default = "default_page")]
    pub page: u32,
    #[serde(default = "default_per_page")]
    pub per_page: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ValidatedPagination {
    pub page: u32,
    pub per_page: u32,
    pub limit: i64,
    pub offset: i64,
}

pub fn default_page() -> u32 {
    1
}

pub fn default_per_page() -> u32 {
    50
}

impl PaginationQuery {
    pub fn validate(&self) -> Result<ValidatedPagination, ApiError> {
        validate_pagination(self.page, self.per_page)
    }
}

pub fn validate_pagination(page: u32, per_page: u32) -> Result<ValidatedPagination, ApiError> {
    if page == 0 || !(1..=100).contains(&per_page) {
        return Err(ApiError::BadRequest(
            "page must be positive and per_page must be between 1 and 100",
        ));
    }
    let offset = i64::from(page - 1)
        .checked_mul(i64::from(per_page))
        .ok_or(ApiError::BadRequest("page is out of range"))?;
    Ok(ValidatedPagination {
        page,
        per_page,
        limit: i64::from(per_page),
        offset,
    })
}

#[cfg(test)]
mod tests {
    use super::validate_pagination;

    #[test]
    fn validates_page_and_per_page_bounds() {
        let valid = validate_pagination(2, 25).expect("valid pagination should pass");
        assert_eq!(valid.limit, 25);
        assert_eq!(valid.offset, 25);

        assert!(validate_pagination(0, 50).is_err());
        assert!(validate_pagination(1, 0).is_err());
        assert!(validate_pagination(1, 101).is_err());
    }
}
