# LinkRakshak (लिंक रक्षक)

**Link Guardian** — A production-ready URL malware scanner that protects you from malicious links, phishing, and online threats.

> *"Kavach for your clicks"* — कवच फॉर योर क्लिक्स

## Features

- **Multi-Engine Scanning**: VirusTotal, Google Safe Browsing, urlscan.io, AbuseIPDB
- **Real-time Results**: Async scanning with progress indicators
- **Risk Scoring**: 0-100 risk score with threat categorization (Clean → Critical)
- **Modern Web UI**: Built with FastAPI, HTMX, and Tailwind CSS
- **REST API**: Full API for integration with other tools
- **Caching**: In-memory caching with Redis support
- **Docker Ready**: Production-ready containerization
- **Rate Limiting**: Configurable request limits
- **Hindi/English UI**: Bilingual interface

## Quick Start

### Prerequisites

- Python 3.11+
- Docker & Docker Compose (optional)
- API keys for security engines (free tiers available)

### 1. Clone and Setup

```bash
cd linkrakshak
cp .env.example .env
```

### 2. Add API Keys

Edit `.env` and add your API keys:

```env
# Get free API keys from:
# VirusTotal: https://www.virustotal.com/gui/sign-up
VIRUSTOTAL_API_KEY=your_key_here

# Google Safe Browsing: https://developers.google.com/safe-browsing/v4/get-started
GOOGLE_SAFE_BROWSING_API_KEY=your_key_here

# urlscan.io: https://urlscan.io/user/signup
URLSCAN_API_KEY=your_key_here

# AbuseIPDB: https://www.abuseipdb.com/api.html
ABUSEIPDB_API_KEY=your_key_here
```

Scans are submitted to urlscan.io with **unlisted** visibility by default. The URL and
scan results are still processed by urlscan.io and anyone with the report link may
be able to view them. Do not scan private or authenticated URLs.

### 3. Run with Docker (Recommended)

```bash
docker-compose up -d
```

Access at http://localhost:8000

### 4. Run Locally

```bash
# Create virtual environment
python -m venv venv
source venv/bin/activate  # Windows: venv\Scripts\activate

# Install dependencies
pip install -r requirements.txt

# Run
uvicorn app.main:app --reload
```

## API Usage

### Scan a URL

```bash
curl -X POST "http://localhost:8000/api/scan" \
  -H "Content-Type: application/json" \
  -d '{"url": "https://example.com", "force_refresh": false}'
```

Response:
```json
{
  "scan_id": "uuid",
  "url": "https://example.com",
  "overall_threat_level": "clean",
  "risk_score": 0,
  "engines_scanned": ["virustotal", "google_safe_browsing"],
  "engine_results": [...],
  "summary": "Overall: Safe (Risk Score: 0/100) | Engines: 0/2 detected threats",
  "scanned_at": "2024-01-15T10:30:00",
  "cached": false
}
```

### Health Check

```bash
curl http://localhost:8000/api/health
```

### List Engines

```bash
curl http://localhost:8000/api/engines
```

## Project Structure

```
linkrakshak/
├── app/
│   ├── api/
│   │   └── routes.py          # API endpoints
│   ├── core/
│   │   └── config.py          # Configuration
│   ├── models/
│   │   └── scan.py            # Data models
│   ├── services/
│   │   ├── base.py            # Base scanner class
│   │   ├── virustotal.py      # VirusTotal integration
│   │   ├── google_safe_browsing.py  # Google Safe Browsing
│   │   ├── urlscan.py         # urlscan.io integration
│   │   ├── abuseipdb.py       # AbuseIPDB integration
│   │   └── manager.py         # Scanner orchestration
│   ├── templates/
│   │   ├── base.html          # Base template
│   │   ├── index.html         # Main page
│   │   └── partials/          # HTMX partials
│   ├── static/
│   │   ├── css/styles.css     # Custom styles
│   │   └── favicon.svg
│   └── main.py                # FastAPI app
├── tests/                     # Unit tests
├── Dockerfile                 # Container build
├── docker-compose.yml         # Multi-container setup
├── requirements.txt           # Python dependencies
└── .env.example              # Environment template
```

## Threat Levels (खतरे के स्तर)

| Level | Hindi | Description | Score Range |
|-------|-------|-------------|-------------|
| Clean | सुरक्षित | No threats detected | 0 |
| Low | कम जोखिम | Minor concerns | 1-25 |
| Medium | मध्यम जोखिम | Suspicious activity | 26-50 |
| High | उच्च जोखिम | Likely malicious | 51-75 |
| Critical | गंभीर खतरा | Confirmed malicious | 76-100 |
| Unknown | अज्ञात | Unable to determine | 10 |

## Adding New Scanners

1. Create new service in `app/services/` extending `BaseScanner`
2. Implement `scan()` and `is_configured()` methods
3. Register in `app/services/manager.py`

## Testing

```bash
# Run tests
pytest tests/ -v

# With coverage
pytest tests/ --cov=app --cov-report=html
```

## Security Considerations

- Never commit `.env` file with real API keys
- Use strong `SECRET_KEY` in production
- Enable HTTPS in production (reverse proxy)
- Configure rate limiting appropriately
- Regularly update dependencies

## Deployment

### Production Checklist

- [ ] Set `DEBUG=false`
- [ ] Use strong `SECRET_KEY`
- [ ] Configure HTTPS (nginx/Traefik)
- [ ] Set up monitoring/logging
- [ ] Configure Redis for caching
- [ ] Set resource limits
- [ ] Enable health checks

### Kubernetes

```yaml
# Example deployment (create k8s/deployment.yaml)
apiVersion: apps/v1
kind: Deployment
metadata:
  name: linkrakshak
spec:
  replicas: 3
  selector:
    matchLabels:
      app: linkrakshak
  template:
    metadata:
      labels:
        app: linkrakshak
    spec:
      containers:
      - name: app
        image: linkrakshak:latest
        ports:
        - containerPort: 8000
        envFrom:
        - secretRef:
            name: linkrakshak-secrets
        resources:
          requests:
            memory: "256Mi"
            cpu: "250m"
          limits:
            memory: "512Mi"
            cpu: "500m"
        livenessProbe:
          httpGet:
            path: /api/health
            port: 8000
          initialDelaySeconds: 10
          periodSeconds: 30
```

## Contributing

1. Fork the repository
2. Create feature branch
3. Add tests for new features
4. Ensure all tests pass
5. Submit pull request

## License

MIT License - feel free to use for personal or commercial projects.

## Support

- Create an issue for bugs
- Check API documentation at `/docs`
- Review engine documentation for API limits

---

**Made with 🛡️ for safer browsing** | **बनाया गया है 🛡️ सुरक्षित ब्राउज़िंग के लिए**