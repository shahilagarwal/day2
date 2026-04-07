#!/bin/bash
# Network Connectivity Test Script
# Validates segmentation between tiers after deployment

set -e

echo "🧪 Network Connectivity Test Suite"
echo "==================================="
echo ""

# Configuration
BASTION_HOST="${1:-bastion-host}"
PRIVATE_HOST="${2:-private-instance}"
DB_ENDPOINT="${3:-database-endpoint}"
SSH_KEY="${4:-~/.ssh/lab-key.pem}"

# Color codes
GREEN='\033[0;32m'
RED='\033[0;31m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

# Test function
test_connection() {
    local test_name="$1"
    local expected="$2"
    local result="$3"
    
    if [ "$result" = "$expected" ]; then
        echo -e "${GREEN}✅ PASS${NC}: $test_name"
        return 0
    else
        echo -e "${RED}❌ FAIL${NC}: $test_name"
        return 1
    fi
}

# Test 1: Internet to Bastion (SSH)
echo "📍 Test 1: Internet → Bastion (SSH)"
ssh_result=$(ssh -i "$SSH_KEY" -o ConnectTimeout=5 -o StrictHostKeyChecking=no ec2-user@$BASTION_HOST "echo success" 2>&1) || ssh_result="failed"
test_connection "SSH to Bastion" "success" "$ssh_result"
echo ""

# Test 2: Bastion to Private Instance (SSH)
echo "📍 Test 2: Bastion → Private Instance (SSH)"
private_result=$(ssh -i "$SSH_KEY" -o ConnectTimeout=5 -o StrictHostKeyChecking=no -A ec2-user@$BASTION_HOST "ssh -o ConnectTimeout=5 ec2-user@$PRIVATE_HOST 'echo success'" 2>&1) || private_result="failed"
test_connection "SSH from Bastion to Private" "success" "$private_result"
echo ""

# Test 3: Private to Database (TCP)
echo "📍 Test 3: Private Instance → Database (TCP 5432)"
db_result=$(ssh -i "$SSH_KEY" -o ConnectTimeout=5 -A ec2-user@$BASTION_HOST "nc -zv $DB_ENDPOINT 5432" 2>&1) || db_result="failed"
if [[ "$db_result" == *"succeeded"* ]] || [[ "$db_result" == *"open"* ]]; then
    test_connection "Database Connection" "success" "success"
else
    test_connection "Database Connection" "success" "failed"
fi
echo ""

# Test 4: Internet to Private (Should FAIL)
echo "📍 Test 4: Internet → Private Instance (Should be BLOCKED)"
internet_to_private=$(ssh -i "$SSH_KEY" -o ConnectTimeout=5 -o StrictHostKeyChecking=no ec2-user@$PRIVATE_HOST "echo success" 2>&1) || internet_to_private="blocked"
if [ "$internet_to_private" = "blocked" ]; then
    echo -e "${GREEN}✅ PASS${NC}: Internet cannot reach Private Instance (Correctly Blocked)"
else
    echo -e "${RED}❌ FAIL${NC}: Internet CAN reach Private Instance (Security Risk!)"
fi
echo ""

# Test 5: Internet to Database (Should FAIL)
echo "📍 Test 5: Internet → Database (Should be BLOCKED)"
internet_to_db=$(nc -zv $DB_ENDPOINT 5432 2>&1) || internet_to_db="blocked"
if [[ "$internet_to_db" == *"blocked"* ]] || [[ "$internet_to_db" == *"timeout"* ]]; then
    echo -e "${GREEN}✅ PASS${NC}: Internet cannot reach Database (Correctly Blocked)"
else
    echo -e "${RED}❌ FAIL${NC}: Internet CAN reach Database (Security Risk!)"
fi
echo ""

echo "==================================="
echo "📊 Connectivity Test Complete"
echo "==================================="
