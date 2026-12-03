//! Minimal FastCGI protocol record builder (internal to gopher payload generation)

/// FastCGI record types
#[allow(dead_code)] // full protocol enum kept for reference
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordType {
    BeginRequest = 1,
    AbortRequest = 2,
    EndRequest = 3,
    Params = 4,
    Stdin = 5,
    Stdout = 6,
    Stderr = 7,
    Data = 8,
    GetValues = 9,
    GetValuesResult = 10,
    UnknownType = 11,
}

/// FastCGI roles
#[allow(dead_code)]
#[repr(u16)]
#[derive(Debug, Clone, Copy)]
pub enum Role {
    Responder = 1,
    Authorizer = 2,
    Filter = 3,
}

/// FastCGI record structure
#[derive(Debug)]
pub struct FastCGIRecord {
    pub records: Vec<Vec<u8>>,
}

impl FastCGIRecord {
    /// Create a name-value pair for FastCGI params
    fn name_value_pair(name: &str, value: &str) -> Vec<u8> {
        let name_bytes = name.as_bytes();
        let value_bytes = value.as_bytes();
        let name_len = name_bytes.len();
        let value_len = value_bytes.len();

        let mut result = Vec::new();

        // Name length (1 or 4 bytes)
        if name_len < 128 {
            result.push(name_len as u8);
        } else {
            result.push(((name_len >> 24) | 0x80) as u8);
            result.push((name_len >> 16) as u8);
            result.push((name_len >> 8) as u8);
            result.push(name_len as u8);
        }

        // Value length (1 or 4 bytes)
        if value_len < 128 {
            result.push(value_len as u8);
        } else {
            result.push(((value_len >> 24) | 0x80) as u8);
            result.push((value_len >> 16) as u8);
            result.push((value_len >> 8) as u8);
            result.push(value_len as u8);
        }

        result.extend_from_slice(name_bytes);
        result.extend_from_slice(value_bytes);
        result
    }

    /// Create a FastCGI record
    fn make_record(record_type: RecordType, request_id: u16, content: &[u8]) -> Vec<u8> {
        let content_length = content.len();
        let mut record = Vec::with_capacity(8 + content_length);

        // Header (8 bytes)
        record.push(1); // Version
        record.push(record_type as u8); // Type
        record.push((request_id >> 8) as u8); // Request ID B1
        record.push(request_id as u8); // Request ID B0
        record.push((content_length >> 8) as u8); // Content Length B1
        record.push(content_length as u8); // Content Length B0
        record.push(0); // Padding Length
        record.push(0); // Reserved

        // Content
        record.extend_from_slice(content);
        record
    }

    /// Create a new FastCGI record with custom environment
    pub fn new(env: Vec<(&str, String)>, data: &[u8], request_id: u16) -> Self {
        let mut records = Vec::new();

        // Begin request record
        let begin_content = [0, Role::Responder as u8, 0, 0, 0, 0, 0, 0];
        records.push(Self::make_record(
            RecordType::BeginRequest,
            request_id,
            &begin_content,
        ));

        // Params records
        for (key, value) in env {
            let param = Self::name_value_pair(key, &value);
            records.push(Self::make_record(RecordType::Params, request_id, &param));
        }

        // Empty params record to end params
        records.push(Self::make_record(RecordType::Params, request_id, &[]));

        // Stdin record with data
        records.push(Self::make_record(RecordType::Stdin, request_id, data));

        // Empty stdin record to end input
        records.push(Self::make_record(RecordType::Stdin, request_id, &[]));

        Self { records }
    }

    /// Convert to bytes
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut result = Vec::new();
        for record in &self.records {
            result.extend_from_slice(record);
        }
        result
    }
}
