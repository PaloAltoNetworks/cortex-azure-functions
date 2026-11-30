"""Static checks on the ARM template. Real deploy checks are done by hand."""

import json
import re
from pathlib import Path

import pytest

TEMPLATE = json.loads((Path(__file__).parent.parent / 'arm_template' / 'private_storage.json').read_text())
RESOURCES = TEMPLATE['resources']
VARS = TEMPLATE['variables']
SENDER = '2b629674-e913-4c01-ae53-ef4638d8f975'  # Azure Event Hubs Data Sender
RECEIVER = 'a638d3c7-ab3a-418d-83e6-5f17a39d4fde'  # Azure Event Hubs Data Receiver


def _one(rtype):
    found = [r for r in RESOURCES if r['type'] == rtype]
    assert len(found) == 1, f'expected one {rtype}, found {len(found)}'
    return found[0]


def _site_settings():
    return {s['name']: s['value'] for s in _one('Microsoft.Web/sites')['properties']['siteConfig']['appSettings']}


def _role(role_id):
    roles = [
        r
        for r in RESOURCES
        if r['type'] == 'Microsoft.Authorization/roleAssignments'
        and role_id in r['properties']['roleDefinitionId']
        and 'condition' not in r
    ]
    assert len(roles) == 1, f'expected one unconditional assignment of role {role_id}, found {len(roles)}'
    return roles[0]


def _deployment(name_var):
    found = [r for r in RESOURCES if r['type'] == 'Microsoft.Resources/deployments' and name_var in r['name']]
    assert len(found) == 1, f'expected one deployment named by {name_var}, found {len(found)}'
    return found[0]


def _function_role(role_id):
    roles = [
        r
        for r in _deployment('functionRolesDeploymentName')['properties']['template']['resources']
        if r['type'] == 'Microsoft.Authorization/roleAssignments' and role_id in r['properties']['roleDefinitionId']
    ]
    assert len(roles) == 1, f'expected one function assignment of role {role_id}, found {len(roles)}'
    return roles[0]


@pytest.mark.parametrize('name', ['cortexHttpEndpoint', 'cortexAccessToken'])
def test_cortex_parameters_are_required_and_not_empty(name):
    # With a default of "" the deploy succeeds and the function can never send. Fail the deploy instead.
    param = TEMPLATE['parameters'][name]
    assert 'defaultValue' not in param
    assert param['minLength'] == 1


def test_namespace_is_private_standard_and_lets_event_grid_in():
    ns = _one('Microsoft.EventHub/namespaces')
    assert ns['sku']['name'] == 'Standard'  # Basic has only one consumer group
    assert ns['properties']['publicNetworkAccess'] == 'Disabled'
    assert ns['properties']['disableLocalAuth'] is True  # identities only, no keys
    rules = _one('Microsoft.EventHub/namespaces/networkRuleSets')['properties']
    assert rules['trustedServiceAccessEnabled'] is True  # Event Grid delivers as a trusted service
    assert rules['publicNetworkAccess'] == 'Disabled'
    assert rules['defaultAction'] == 'Deny'  # stays closed even if public access is turned on later


def test_namespace_name_is_unique_per_deployment_not_fixed():
    # Event Hub namespace names are global in Azure: a fixed name fails for the second customer.
    assert 'uniqueString' in VARS['eventHubNamespaceName'] or 'onePerResource' in VARS['eventHubNamespaceName']
    assert VARS['eventHubNamespaceName'].startswith("[format('cortexeg-")


def test_hub_contract_name_partitions_and_retention():
    hub = _one('Microsoft.EventHub/namespaces/eventhubs')
    assert VARS['eventHubName'] == 'vnet-flow-events'  # contract with the trigger in function_app.py
    assert hub['properties']['partitionCount'] == 8  # cannot be changed later
    assert hub['properties']['messageRetentionInDays'] == 7


def test_consumer_group_contract_name():
    cg = _one('Microsoft.EventHub/namespaces/eventhubs/consumergroups')
    assert VARS['eventHubConsumerGroupName'] == 'cortex-function'
    assert 'eventHubConsumerGroupName' in cg['name']


def test_private_endpoint_and_dns_for_the_namespace():
    pes = [r for r in RESOURCES if r['type'] == 'Microsoft.Network/privateEndpoints']
    eh = [
        p for p in pes if p['properties']['privateLinkServiceConnections'][0]['properties']['groupIds'] == ['namespace']
    ]
    assert len(eh) == 1
    zones = [r['name'] for r in RESOURCES if r['type'] == 'Microsoft.Network/privateDnsZones']
    assert "[variables('privateEventHubDnsZoneName')]" in zones
    assert VARS['privateEventHubDnsZoneName'] == 'privatelink.servicebus.windows.net'
    links = [r['name'] for r in RESOURCES if r['type'] == 'Microsoft.Network/privateDnsZones/virtualNetworkLinks']
    assert "[variables('privateEventHubDnsZoneVirtualNetworkLinkName')]" in links
    groups = [r['name'] for r in RESOURCES if r['type'] == 'Microsoft.Network/privateEndpoints/privateDnsZoneGroups']
    assert "[variables('privateEndpointPrivateDnsZoneGroupsEventHubName')]" in groups


def test_function_app_has_system_identity():
    assert _one('Microsoft.Web/sites')['identity'] == {'type': 'SystemAssigned'}


def test_function_can_receive_from_the_namespace():
    role = _function_role(RECEIVER)
    assert "'Microsoft.EventHub/namespaces'," in role['scope']  # the namespace itself, not the hub
    assert role['properties']['principalId'] == "[parameters('functionPrincipalId')]"
    assert role['properties']['principalType'] == 'ServicePrincipal'


def test_event_grid_identity_can_send_to_the_hub():
    _one('Microsoft.ManagedIdentity/userAssignedIdentities')
    role = _role(SENDER)
    assert 'Microsoft.EventHub/namespaces/eventhubs' in role['scope']
    assert 'userAssignedIdentities' in role['properties']['principalId']
    assert role['properties']['principalType'] == 'ServicePrincipal'


def test_role_assignment_names_are_stable_guids():
    assert _role(SENDER)['name'].startswith('[guid(')


def test_trigger_connection_setting():
    value = _site_settings()['EventHubConnection__fullyQualifiedNamespace']
    assert value == "[format('{0}.servicebus.windows.net', variables('eventHubNamespaceName'))]"


@pytest.mark.parametrize('prefix', ['AzureWebJobsStorage', 'EventHubConnection'])
def test_host_connections_use_the_system_identity(prefix):
    # Without this, an AZURE_CLIENT_ID app setting makes the host use that identity, which has no role here.
    assert _site_settings()[f'{prefix}__credential'] == 'managedidentity'


def test_blob_trigger_settings_are_gone():
    settings = _site_settings()
    assert 'AzureFunctionsJobHost__extensions__blobs__maxDegreeOfParallelism' not in settings
    assert 'blobMaxDegreeOfParallelism' not in TEMPLATE['parameters']


def test_function_subnet_keeps_the_storage_service_endpoint():
    # T13: without it, every redeploy removed the endpoint the README network steps add, and reads of a
    # restricted storage account failed with AuthorizationFailure until the steps were done again.
    vnet = _one('Microsoft.Network/virtualNetworks')
    subnet = next(s for s in vnet['properties']['subnets'] if s['name'] == "[variables('functionSubnetName')]")
    assert {'service': 'Microsoft.Storage'} in subnet['properties']['serviceEndpoints']


def test_readme_matches_this_collector():
    readme = (Path(__file__).parent.parent / 'README.md').read_text()
    assert 'maxDegreeOfParallelism' not in readme  # blob trigger tuning no longer exists
    assert 'vnet-flow-logs-eventgrid%2Farm_template%2Fprivate_storage.json' in readme  # Deploy button


def test_token_parameter_is_hidden_in_the_deployment_history():
    # 'string' shows the token in plain text under Deployments → Inputs; 'securestring' does not.
    assert TEMPLATE['parameters']['cortexAccessToken']['type'] == 'securestring'


def test_url_guard_settings_match_the_target_parameters():
    # function_app only reads blobs from this account and container (URL guard).
    settings = _site_settings()
    assert settings['TARGET_STORAGE_ACCOUNT_NAME'] == "[parameters('targetStorageAccountName')]"
    assert settings['STORAGE_ENDPOINT_SUFFIX'] == '[environment().suffixes.storage]'
    assert settings['CONTAINER_NAME'] == "[parameters('targetContainerName')]"


def test_app_starts_after_event_hub_dns_is_ready():
    deps = ' '.join(_one('Microsoft.Web/sites')['dependsOn'])
    assert 'eventHubPrivateDnsZoneGroup' in deps


def test_new_resources_are_tagged():
    for rtype in (
        'Microsoft.EventHub/namespaces',
        'Microsoft.Network/privateEndpoints',
        'Microsoft.ManagedIdentity/userAssignedIdentities',
        'Microsoft.OperationalInsights/workspaces',
        'Microsoft.Insights/components',
    ):
        for r in [r for r in RESOURCES if r['type'] == rtype]:
            assert r.get('tags') == {'cortex-collector': 'vnet-eventgrid'}, r['name']


def test_function_logs_go_to_app_insights_with_a_capped_workspace():
    # Review: without App Insights nobody can see the collector's errors.
    ws = _one('Microsoft.OperationalInsights/workspaces')
    assert ws['properties']['workspaceCapping']['dailyQuotaGb'] == 1  # caps the customer's cost
    ai = _one('Microsoft.Insights/components')
    assert ai['properties']['WorkspaceResourceId'] == (
        "[resourceId('Microsoft.OperationalInsights/workspaces', variables('logWorkspaceName'))]"
    )
    assert ai['properties']['IngestionMode'] == 'LogAnalytics'
    assert "variables('appInsightsName')" in _site_settings()['APPLICATIONINSIGHTS_CONNECTION_STRING']
    assert (
        "[resourceId('Microsoft.Insights/components', variables('appInsightsName'))]"
        in (_one('Microsoft.Web/sites')['dependsOn'])
    )


# ---------------------------------------------------------------- customer side (nested deployment)

READER = '2a2b9908-6ea1-4ae2-8e65-a410df84e7d1'  # Storage Blob Data Reader
TEXT = (Path(__file__).parent.parent / 'arm_template' / 'private_storage.json').read_text()


def _customer_side():
    return _deployment('customerSideDeploymentName')


def _inner_resources():
    return _customer_side()['properties']['template']['resources']


def _inner(rtype):
    found = [r for r in _inner_resources() if r['type'] == rtype]
    assert len(found) == 1, f'expected one inner {rtype}, found {len(found)}'
    return found[0]


def _subscription():
    return _inner('Microsoft.EventGrid/systemTopics/eventSubscriptions')['properties']


def test_customer_side_is_one_nested_deployment_in_the_target_rg():
    d = _customer_side()
    # The system topic must sit in the storage account's resource group.
    assert d['resourceGroup'] == "[parameters('targetStorageAccountResourceGroup')]"
    assert d['properties']['mode'] == 'Incremental'  # never delete other resources in the customer RG
    assert d['properties']['expressionEvaluationOptions'] == {'scope': 'inner'}
    assert d['name'] == "[variables('customerSideDeploymentName')]"
    assert 'onePerResourceGroupAndStorageAccountAndContainer' in VARS['customerSideDeploymentName']


def test_existing_topic_parameter_is_optional():
    assert TEMPLATE['parameters']['existingSystemTopicName']['defaultValue'] == ''
    assert VARS['useExistingTopic'] == "[not(empty(parameters('existingSystemTopicName')))]"


def test_topic_is_created_only_when_the_customer_has_none():
    topic = _inner('Microsoft.EventGrid/systemTopics')
    assert topic['condition'] == "[parameters('createTopic')]"
    assert topic['properties']['topicType'] == 'Microsoft.Storage.StorageAccounts'
    source = topic['properties']['source']
    assert source == "[resourceId('Microsoft.Storage/storageAccounts', parameters('accountName'))]"
    assert topic['location'] == "[parameters('accountLocation')]"
    # UserAssigned: our subscription delivers with the UAMI, which has its role before the topic exists.
    # SystemAssigned: a later collector on the same account reuses this topic and delivers with that identity.
    assert topic['identity'] == {
        'type': 'SystemAssigned, UserAssigned',
        'userAssignedIdentities': {"[parameters('uamiId')]": {}},
    }
    assert topic['tags'] == {'cortex-collector': 'vnet-eventgrid'}
    passed = _customer_side()['properties']['parameters']['createTopic']['value']
    assert passed == "[not(variables('useExistingTopic'))]"


def test_existing_topic_is_never_declared():
    # Declaring the customer's topic would reset its identities on redeploy and break their subscriptions.
    topics = [r for r in _inner_resources() if r['type'] == 'Microsoft.EventGrid/systemTopics']
    assert len(topics) == 1 and topics[0]['condition'] == "[parameters('createTopic')]"
    assert 'Microsoft.EventGrid/systemTopics' not in [r['type'] for r in RESOURCES]


def test_created_topic_and_subscription_names_are_unique_per_deployment():
    # A fixed topic name lets a 2nd collector take over the 1st one's topic.
    # A fixed subscription name can overwrite a customer subscription with the same name.
    for var in ('customerTopicName', 'eventSubscriptionName'):
        assert 'onePerResourceGroupAndStorageAccountAndContainer' in VARS[var], var
    assert "parameters('existingSystemTopicName')" in VARS['customerTopicName']


def test_subscription_partition_key_is_the_blob_subject():
    # Byte-offset resume depends on this: one blob -> one partition -> one reader at a time, in order.
    dest = _subscription()['deliveryWithResourceIdentity']['destination']['properties']
    assert dest['deliveryAttributeMappings'] == [
        {'name': 'PartitionKey', 'type': 'Dynamic', 'properties': {'sourceField': 'subject'}}
    ]


def test_subscription_delivers_to_our_hub():
    dest = _subscription()['deliveryWithResourceIdentity']['destination']
    assert dest['endpointType'] == 'EventHub'
    assert dest['properties']['resourceId'] == "[parameters('eventHubId')]"
    passed = _customer_side()['properties']['parameters']['eventHubId']['value']
    assert "'Microsoft.EventHub/namespaces/eventhubs'" in passed and "variables('eventHubName')" in passed


def test_subscription_identity_is_our_uami_or_the_existing_topics_own():
    identity = _subscription()['deliveryWithResourceIdentity']['identity']
    assert identity.startswith("[if(parameters('createTopic')")
    assert "'UserAssigned'" in identity and "parameters('uamiId')" in identity and "'SystemAssigned'" in identity


def test_subscription_filter_schema_and_retry():
    sub = _subscription()
    f = sub['filter']
    assert f['includedEventTypes'] == ['Microsoft.Storage.BlobCreated']
    assert f['subjectBeginsWith'] == "[format('/blobServices/default/containers/{0}/', parameters('containerName'))]"
    assert f['subjectEndsWith'] == 'PT1H.json'
    assert sub['eventDeliverySchema'] == 'EventGridSchema'  # parse_event reads eventType and data.url
    assert sub['retryPolicy'] == {'maxDeliveryAttempts': 30, 'eventTimeToLiveInMinutes': 1440}
    assert set(f) == {'includedEventTypes', 'subjectBeginsWith', 'subjectEndsWith'}
    container = _customer_side()['properties']['parameters']['containerName']['value']
    assert container == "[parameters('targetContainerName')]"


@pytest.mark.parametrize('n', [1, 2, 3])
def test_real_flow_log_events_pass_the_filter(n):
    # Apply the template's own filter values to real captured events.
    event = json.loads((Path(__file__).parent / 'data' / f'event_{n}.json').read_text())
    event = event[0] if isinstance(event, list) else event
    f = _subscription()['filter']
    prefix = re.fullmatch(r"\[format\('(.*)', parameters\('containerName'\)\)\]", f['subjectBeginsWith'])
    container = TEMPLATE['parameters']['targetContainerName']['defaultValue']
    assert event['eventType'] in f['includedEventTypes']
    assert event['subject'].startswith(prefix.group(1).format(container))
    assert event['subject'].endswith(f['subjectEndsWith'])


def test_subscription_waits_for_both_sender_roles():
    # Event Grid checks delivery when the subscription is created; without the role the create fails.
    # A role with a "scope" is an extension resource: ARM finds it only by extensionResourceId(scope, type, name).
    deps = _customer_side()['dependsOn']
    senders = [
        r
        for r in RESOURCES
        if r['type'] == 'Microsoft.Authorization/roleAssignments' and SENDER in r['properties']['roleDefinitionId']
    ]
    assert len(senders) == 2
    for role in senders:
        scope, name = role['scope'][1:-1], role['name'][1:-1]
        assert f"[extensionResourceId({scope}, 'Microsoft.Authorization/roleAssignments', {name})]" in deps


def test_existing_topic_identity_can_send_to_the_hub():
    roles = [
        r
        for r in RESOURCES
        if r['type'] == 'Microsoft.Authorization/roleAssignments' and SENDER in r['properties']['roleDefinitionId']
    ]
    existing = [r for r in roles if r.get('condition') == "[variables('useExistingTopic')]"]
    assert len(roles) == 2 and len(existing) == 1
    role = existing[0]
    assert 'Microsoft.EventHub/namespaces/eventhubs' in role['scope']
    # reference() runs even when condition is false; if() keeps it from failing when there is no existing topic.
    assert role['properties']['principalId'].startswith("[if(variables('useExistingTopic'), reference(")
    assert role['name'].startswith('[guid(')


def test_function_can_read_the_target_account_by_identity():
    role = _inner('Microsoft.Authorization/roleAssignments')
    assert READER in role['properties']['roleDefinitionId']
    assert role['scope'] == "[format('Microsoft.Storage/storageAccounts/{0}', parameters('accountName'))]"
    assert role['properties']['principalId'] == "[parameters('functionPrincipalId')]"
    assert role['properties']['principalType'] == 'ServicePrincipal'
    assert role['name'].startswith('[guid(')
    passed = _customer_side()['properties']['parameters']['functionPrincipalId']['value']
    assert "'Microsoft.Web/sites'" in passed and 'identity.principalId' in passed


def test_target_account_keys_are_never_read():
    # Identity only. No code reads TargetAccountConnection.
    assert 'TargetAccountConnection' not in _site_settings()


# ---------------------------------------------------------------- no account keys at all

BLOB_OWNER = 'b7e6dc6d-f1e8-4753-8033-0f276bb0955b'  # Storage Blob Data Owner
TABLE_CONTRIBUTOR = '0a9a7e1f-b9d0-4cc4-a60d-0319b160aaa3'  # Storage Table Data Contributor
FUNCTION_PRINCIPAL = (
    "[reference(resourceId('Microsoft.Web/sites', variables('functionAppName')), '2020-12-01', 'full')"
    '.identity.principalId]'
)


def test_no_account_key_anywhere_in_the_template():
    assert 'listkeys(' not in TEXT.lower()
    assert 'accountkey=' not in TEXT.lower()


def test_internal_storage_refuses_account_keys():
    assert _one('Microsoft.Storage/storageAccounts')['properties']['allowSharedKeyAccess'] is False


def test_key_based_settings_are_gone():
    # The host prefers AzureWebJobsStorage over the __*ServiceUri settings, so it must not exist at all.
    assert not {'AzureWebJobsStorage', 'CHECKPOINT_CONNECTION'} & set(_site_settings())


def test_checkpoint_table_url_is_set():
    # Without it the app does not fail: it runs with no checkpoint and re-sends every file.
    assert 'primaryEndpoints.table' in _site_settings()['CHECKPOINT_TABLE_URL']


@pytest.mark.parametrize('role_id', [BLOB_OWNER, TABLE_CONTRIBUTOR])
def test_function_identity_has_data_roles_on_internal_storage(role_id):
    role = _function_role(role_id)
    assert role['scope'].endswith("storageAccounts/{0}', parameters('internalStorageAccountName'))]")
    assert role['properties']['principalId'] == "[parameters('functionPrincipalId')]"
    assert role['properties']['principalType'] == 'ServicePrincipal'


def test_function_role_names_change_with_the_identity():
    # Delete only the app and redeploy: new identity, so new names. Same name -> RoleAssignmentUpdateNotPermitted.
    d = _deployment('functionRolesDeploymentName')
    assert d['properties']['parameters']['functionPrincipalId']['value'] == FUNCTION_PRINCIPAL
    for role_id in (BLOB_OWNER, TABLE_CONTRIBUTOR, RECEIVER):
        assert f"parameters('functionPrincipalId'), '{role_id}')]" in _function_role(role_id)['name']


def test_customer_side_outputs():
    assert set(TEMPLATE['outputs']) == {'customerTopicName', 'createdCustomerTopic', 'eventSubscriptionName'}
