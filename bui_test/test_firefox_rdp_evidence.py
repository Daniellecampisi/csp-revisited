"""Evidence isolation checks for the existing-profile Firefox backend."""
import unittest
from firefox_content_expansion import child_security_errors, data_execution_witness


class FirefoxEvidenceTests(unittest.TestCase):
    def error(self, **overrides):
        p=dict(sourceName='blob:http://example.test/id',innerWindowID=123,error=True,
               warning=False,category='CSP_CSPInlineScriptViolation2')
        p.update(overrides)
        return dict(pageError=p)

    def test_current_document_only(self):
        wanted=self.error()
        observed=[self.error(innerWindowID=122),self.error(sourceName='blob:http://example.test/other'),wanted]
        self.assertEqual(child_security_errors(observed,'blob:http://example.test/id',123),[wanted])

    def test_report_only_warning_and_parser_message_are_not_enforcement(self):
        observed=[self.error(error=False,warning=True),self.error(warning=True),
                  self.error(category='HTML_PARSER__DOCTYPE'),dict(pageError={})]
        self.assertEqual(child_security_errors(observed,'blob:http://example.test/id',123),[])

    def witness_packets(self):
        href="data:text/html,<script>window.location='https://attacker.com/report/report'</script>"
        frame=dict(actor='child1',url=href,isTopLevelTarget=False,topInnerWindowId=55,browsingContextID=66)
        network=dict(url='https://attacker.com/report/report',method='GET',browsingContextID=66,cause=dict(type='subdocument'),stacktraceResourceId=77)
        trace=dict(resourceId=77,stacktraceAvailable=True,lastFrame=dict(filename=href,lineNumber=1,columnNumber=9,functionName=None))
        packets=[dict(type='target-available-form',target=frame),
                 dict(type='resources-available-array',array=[['network-event',[network]]],**{'from':'watcher'}),
                 dict(type='resources-available-array',array=[['network-event-stacktrace',[trace]]],**{'from':'child1'})]
        return href,packets

    def test_original_script_stack_is_positive_witness(self):
        href,p=self.witness_packets()
        self.assertEqual(len(data_execution_witness(p,href,55)),1)

    def test_navigation_without_original_stack_is_not_execution(self):
        href,p=self.witness_packets()
        self.assertFalse(data_execution_witness(p[:2],href,55))
        p[-1]['array'][0][1][0]['lastFrame']['filename']='debugger eval code'
        self.assertFalse(data_execution_witness(p,href,55))

    def test_wrong_frame_or_resource_cannot_supply_witness(self):
        href,p=self.witness_packets()
        self.assertFalse(data_execution_witness(p,href,999))
        p[-1]['array'][0][1][0]['resourceId']=78
        self.assertFalse(data_execution_witness(p,href,55))

    def test_d11_requires_original_stack_and_specific_enforced_parent_block(self):
        href,p=self.witness_packets();p.pop(1)
        url='http://10.0.2.2:8765/expansion/fixture/firefox_D_named_iframe_D11'
        block=dict(sourceName=url,innerWindowID=55,error=True,warning=False,category='CSP_CSPGenericViolation',
                   errorMessage='blocked (frame-src) https://attacker.com/report/report directive frame-src data:')
        p.append(dict(type='resources-available-array',array=[['error-message',[dict(pageError=block)]]],**{'from':'parent'}))
        self.assertEqual(len(data_execution_witness(p,href,55,url)),1)
        block['innerWindowID']=999
        self.assertFalse(data_execution_witness(p,href,55,url))
        block['innerWindowID']=55;block['error']=False;block['warning']=True
        self.assertFalse(data_execution_witness(p,href,55,url))


if __name__=='__main__':unittest.main()
