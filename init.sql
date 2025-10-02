-- Initialize the vulnerability database schema

CREATE EXTENSION IF NOT EXISTS "uuid-ossp";
CREATE EXTENSION IF NOT EXISTS "timescaledb";

-- Main vulnerabilities table
CREATE TABLE IF NOT EXISTS vulnerabilities (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    source_id VARCHAR(255) UNIQUE NOT NULL,
    source_type VARCHAR(50) NOT NULL,
    title TEXT NOT NULL,
    description TEXT,
    severity_score FLOAT CHECK (severity_score >= 0 AND severity_score <= 10),
    severity_level VARCHAR(20) CHECK (severity_level IN ('critical', 'high', 'medium', 'low', 'unknown')),
    primary_attack_vector VARCHAR(100),
    affected_models TEXT[],
    mitigation_strategies TEXT,
    raw_data JSONB,
    first_seen TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    last_updated TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    status VARCHAR(50) DEFAULT 'active',
    tags TEXT[],
    references TEXT[],
    cve_ids TEXT[],
    mitre_techniques TEXT[]
);

-- Create indexes
CREATE INDEX idx_vulnerabilities_source_type ON vulnerabilities(source_type);
CREATE INDEX idx_vulnerabilities_severity ON vulnerabilities(severity_level);
CREATE INDEX idx_vulnerabilities_first_seen ON vulnerabilities(first_seen DESC);
CREATE INDEX idx_vulnerabilities_tags ON vulnerabilities USING GIN(tags);
CREATE INDEX idx_vulnerabilities_models ON vulnerabilities USING GIN(affected_models);
CREATE INDEX idx_vulnerabilities_attack_vector ON vulnerabilities(primary_attack_vector);

-- Convert to TimescaleDB hypertable for time-series optimization
SELECT create_hypertable('vulnerabilities', 'first_seen', if_not_exists => TRUE);

-- Source sync tracking
CREATE TABLE IF NOT EXISTS source_sync_status (
    source_name VARCHAR(255) PRIMARY KEY,
    last_sync TIMESTAMP WITH TIME ZONE,
    next_sync TIMESTAMP WITH TIME ZONE,
    sync_status VARCHAR(50),
    error_count INT DEFAULT 0,
    last_error TEXT,
    metadata JSONB,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);

-- Deduplication tracking
CREATE TABLE IF NOT EXISTS vulnerability_hashes (
    content_hash VARCHAR(64) PRIMARY KEY,
    vulnerability_id UUID REFERENCES vulnerabilities(id) ON DELETE CASCADE,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);

CREATE INDEX idx_vulnerability_hashes_created ON vulnerability_hashes(created_at DESC);

-- Alert history
CREATE TABLE IF NOT EXISTS alert_history (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    vulnerability_id UUID REFERENCES vulnerabilities(id) ON DELETE CASCADE,
    alert_type VARCHAR(50),
    channel VARCHAR(50),
    priority VARCHAR(20),
    sent_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    status VARCHAR(50),
    error_message TEXT,
    metadata JSONB
);

CREATE INDEX idx_alert_history_vulnerability ON alert_history(vulnerability_id);
CREATE INDEX idx_alert_history_sent_at ON alert_history(sent_at DESC);

-- Subscriptions
CREATE TABLE IF NOT EXISTS alert_subscriptions (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    email VARCHAR(255),
    webhook_url TEXT,
    filters JSONB,
    alert_types TEXT[],
    is_active BOOLEAN DEFAULT TRUE,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    last_alert_sent TIMESTAMP WITH TIME ZONE
);

CREATE INDEX idx_subscriptions_active ON alert_subscriptions(is_active);

-- Statistics table for aggregated metrics
CREATE TABLE IF NOT EXISTS vulnerability_stats (
    date DATE PRIMARY KEY,
    total_count INT DEFAULT 0,
    critical_count INT DEFAULT 0,
    high_count INT DEFAULT 0,
    medium_count INT DEFAULT 0,
    low_count INT DEFAULT 0,
    sources_active INT DEFAULT 0,
    duplicates_detected INT DEFAULT 0,
    alerts_sent INT DEFAULT 0,
    metadata JSONB
);

-- Create a view for recent vulnerabilities
CREATE OR REPLACE VIEW recent_vulnerabilities AS
SELECT 
    v.*,
    array_length(v.affected_models, 1) as affected_models_count,
    array_length(v.tags, 1) as tags_count
FROM vulnerabilities v
WHERE v.first_seen >= NOW() - INTERVAL '7 days'
ORDER BY v.first_seen DESC;

-- Create a view for vulnerability trends
CREATE OR REPLACE VIEW vulnerability_trends AS
SELECT 
    date_trunc('day', first_seen) as day,
    COUNT(*) as total,
    COUNT(*) FILTER (WHERE severity_level = 'critical') as critical,
    COUNT(*) FILTER (WHERE severity_level = 'high') as high,
    COUNT(*) FILTER (WHERE severity_level = 'medium') as medium,
    COUNT(*) FILTER (WHERE severity_level = 'low') as low,
    array_agg(DISTINCT source_type) as sources
FROM vulnerabilities
WHERE first_seen >= NOW() - INTERVAL '30 days'
GROUP BY date_trunc('day', first_seen)
ORDER BY day DESC;

-- Function to update statistics
CREATE OR REPLACE FUNCTION update_vulnerability_stats()
RETURNS void AS $$
BEGIN
    INSERT INTO vulnerability_stats (
        date,
        total_count,
        critical_count,
        high_count,
        medium_count,
        low_count
    )
    SELECT 
        CURRENT_DATE,
        COUNT(*),
        COUNT(*) FILTER (WHERE severity_level = 'critical'),
        COUNT(*) FILTER (WHERE severity_level = 'high'),
        COUNT(*) FILTER (WHERE severity_level = 'medium'),
        COUNT(*) FILTER (WHERE severity_level = 'low')
    FROM vulnerabilities
    WHERE DATE(first_seen) = CURRENT_DATE
    ON CONFLICT (date) DO UPDATE SET
        total_count = EXCLUDED.total_count,
        critical_count = EXCLUDED.critical_count,
        high_count = EXCLUDED.high_count,
        medium_count = EXCLUDED.medium_count,
        low_count = EXCLUDED.low_count;
END;
$$ LANGUAGE plpgsql;

-- Trigger to update timestamps
CREATE OR REPLACE FUNCTION update_updated_at()
RETURNS TRIGGER AS $$
BEGIN
    NEW.updated_at = NOW();
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER update_vulnerabilities_updated_at
    BEFORE UPDATE ON vulnerabilities
    FOR EACH ROW
    EXECUTE FUNCTION update_updated_at();

CREATE TRIGGER update_source_sync_updated_at
    BEFORE UPDATE ON source_sync_status
    FOR EACH ROW
    EXECUTE FUNCTION update_updated_at();

CREATE TRIGGER update_subscriptions_updated_at
    BEFORE UPDATE ON alert_subscriptions
    FOR EACH ROW
    EXECUTE FUNCTION update_updated_at();