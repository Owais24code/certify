# OpenSSL Security Monitoring with ELK Stack

This guide provides a complete walkthrough for setting up an automated OpenSSL security monitoring system using the ELK (Elasticsearch, Logstash, Kibana) stack.

## Architecture

- **SSL Monitor (Python)**: A custom container that periodically checks SSL certificates for specified domains and sends the data to Logstash.
- **Logstash**: Receives JSON data from the monitor, processes it, and indexes it into Elasticsearch.
- **Elasticsearch**: Stores the SSL certificate data.
- **Kibana**: Visualizes the data (dashboards, alerts).

## Prerequisites
- Docker and Docker Compose installed on your machine.

## Setup Instructions

### 1. Configure Domains
Open the `.env` file or `docker-compose.yml` and update the `DOMAINS` environment variable with the list of domains you want to monitor.
```yaml
environment:
  - DOMAINS=google.com,yourdomain.com,example.org
```

### 2. Start the Stack
Run the following command in the project root:
```bash
docker-compose up --build -d
```
This will build the python monitor image and start all 4 containers.

### 3. Verify Operation
Check the logs of the monitor to ensure it is running:
```bash
docker-logs ssl-monitor
```
You should see output indicating it is checking domains and sending data to Logstash.

### 4. Access Kibana
1. Open your browser and go to `http://localhost:5601`.
2. Go to **Stack Management** > **Index Patterns**.
3. Create a new index pattern for `ssl-monitor-*`.
4. Select `@timestamp` as the time field.

### 5. Visualize Data
Go to **Discover** to see the raw data. You can now build visualizations such as:
- **Data Table**: Show `domain`, `ssl_expiry_date`, and `days_remaining`.
- **Metric**: Average `days_remaining`.
- **Pie Chart**: `status` (valid vs error).

## Customization
- **Check Interval**: Modify `CHECK_INTERVAL` (in seconds) in `docker-compose.yml` to change how often domains are checked.
- **Python Script**: Edit `monitor/monitor.py` to add more OpenSSL checks (e.g., specific vulnerability checks).
